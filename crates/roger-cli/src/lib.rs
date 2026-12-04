//! Command-line configuration, runtime composition, and process lifecycle.

use std::{fmt, net::SocketAddr, path::PathBuf, str::FromStr, sync::Arc, time::Duration};

#[cfg(feature = "control")]
use std::net::IpAddr;

#[cfg(any(feature = "control", feature = "proxy"))]
use clap::ValueEnum;
use clap::{Args, Parser, Subcommand};
#[cfg(feature = "control")]
use roger_control::{
    Aggregator, AggregatorConfig, AggregatorError, CompiledSnapshot, ControlError, ProviderRef,
    SyncHub, serve_admin, serve_grpc,
};
#[cfg(feature = "proxy")]
use roger_ir::ListenerProtocol;
#[cfg(feature = "control")]
use roger_provider_docker::{DockerMode, DockerProvider, DockerProviderConfig, SwarmEndpointMode};
#[cfg(feature = "control")]
use roger_provider_file::{FileProvider, FileProviderConfig};
#[cfg(feature = "proxy")]
use roger_proxy::{
    AccessLogConfig, AccessLogFormat, ConfigSyncConfig, DataPlane, DataPlaneConfig,
    StaticListenerConfig,
};
use thiserror::Error;
use tokio::{
    sync::watch,
    task::{JoinHandle, JoinSet},
};

#[cfg(feature = "control")]
pub use roger_control as control;
#[cfg(feature = "control")]
pub use roger_provider_docker as provider_docker;
#[cfg(feature = "control")]
pub use roger_provider_file as provider_file;
#[cfg(feature = "proxy")]
pub use roger_proxy as proxy;

/// Control/proxy connection endpoint independent of the control-plane crate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Endpoint {
    /// TCP socket address parsed from `tcp://host:port`.
    Tcp(String),
    /// Unix-domain socket path parsed from `unix:///path/to/socket`.
    Unix(PathBuf),
}

impl fmt::Display for Endpoint {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Tcp(address) => write!(formatter, "tcp://{address}"),
            Self::Unix(path) => write!(formatter, "unix://{}", path.display()),
        }
    }
}

impl FromStr for Endpoint {
    type Err = EndpointParseError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        if let Some(address) = value.strip_prefix("tcp://") {
            if !address.is_empty() {
                return Ok(Self::Tcp(address.to_owned()));
            }
        } else if let Some(path) = value.strip_prefix("unix://")
            && !path.is_empty()
        {
            return Ok(Self::Unix(PathBuf::from(path)));
        }
        Err(EndpointParseError(value.to_owned()))
    }
}

/// Invalid control/proxy endpoint.
#[derive(Debug, Error)]
#[error("invalid endpoint `{0}`; expected tcp://host:port or unix:///path")]
pub struct EndpointParseError(String);

/// Roger command-line interface.
#[derive(Debug, Clone, Parser)]
#[command(
    name = "roger",
    version,
    about = "Roger reverse proxy control plane and runtime"
)]
pub struct Cli {
    /// Runtime mode.
    #[command(subcommand)]
    pub command: Command,
}

/// Supported runtime modes.
#[derive(Debug, Clone, Subcommand)]
pub enum Command {
    /// Run control and proxy lifecycle in one process over a Unix socket.
    #[cfg(all(feature = "control", feature = "proxy"))]
    Standalone(StandaloneArgs),
    /// Run the control plane.
    #[cfg(feature = "control")]
    Control(ControlArgs),
    /// Run the data-plane proxy.
    #[cfg(feature = "proxy")]
    Proxy(ProxyArgs),
}

/// Docker discovery mode exposed by the CLI.
#[cfg(feature = "control")]
#[derive(Debug, Clone, Copy, Default, ValueEnum)]
pub enum DockerModeArg {
    /// Inspect local standalone containers.
    #[default]
    Standalone,
    /// Poll Swarm services and tasks.
    Swarm,
}

#[cfg(feature = "control")]
impl From<DockerModeArg> for DockerMode {
    fn from(value: DockerModeArg) -> Self {
        match value {
            DockerModeArg::Standalone => Self::Standalone,
            DockerModeArg::Swarm => Self::Swarm,
        }
    }
}

/// Swarm endpoint strategy exposed by the CLI.
#[cfg(feature = "control")]
#[derive(Debug, Clone, Copy, Default, ValueEnum)]
pub enum SwarmEndpointModeArg {
    /// Use service virtual IPs.
    Vip,
    /// Use individual task addresses.
    #[default]
    Task,
}

#[cfg(feature = "control")]
impl From<SwarmEndpointModeArg> for SwarmEndpointMode {
    fn from(value: SwarmEndpointModeArg) -> Self {
        match value {
            SwarmEndpointModeArg::Vip => Self::Vip,
            SwarmEndpointModeArg::Task => Self::Task,
        }
    }
}

/// Control-plane process arguments.
#[cfg(feature = "control")]
#[derive(Debug, Clone, Args)]
pub struct ControlArgs {
    /// ConfigSync gRPC endpoint.
    #[arg(long, default_value = "tcp://127.0.0.1:50051", value_parser = parse_endpoint)]
    pub listen: Endpoint,
    /// Admin HTTP listen address.
    #[arg(long, default_value = "127.0.0.1:9090")]
    pub admin_listen: SocketAddr,
    /// YAML file provider configuration paths.
    #[arg(long = "file-provider")]
    pub file_providers: Vec<PathBuf>,
    /// PEM certificate and private-key directory.
    #[arg(long)]
    pub cert_dir: Option<PathBuf>,
    /// Enable Docker-provider discovery using Docker CLI environment/context.
    #[arg(long)]
    pub docker_provider: bool,
    /// Docker standalone or Swarm discovery mode.
    #[arg(long, value_enum, default_value_t)]
    pub docker_mode: DockerModeArg,
    /// Swarm endpoint strategy.
    #[arg(long, value_enum, default_value_t)]
    pub swarm_endpoint_mode: SwarmEndpointModeArg,
    /// Preferred Docker network.
    #[arg(long)]
    pub docker_network: Option<String>,
    /// Prefer published host bindings over container/task addresses.
    #[arg(long)]
    pub docker_bind_port_ip: bool,
    /// Address used for host-network and unspecified Docker addresses.
    #[arg(long)]
    pub fallback_node_ip: Option<IpAddr>,
    /// Listener address emitted for Docker HTTP routes.
    #[arg(long)]
    pub docker_http_listen: Option<String>,
    /// Listener address emitted for Docker TLS routes.
    #[arg(long, default_value = "0.0.0.0:443")]
    pub docker_https_listen: String,
    /// Docker standalone reconciliation and Swarm polling interval.
    #[arg(long, default_value_t = 60)]
    pub docker_reconcile_seconds: u64,
    /// Provider and aggregate merge debounce period.
    #[arg(long, default_value_t = 200)]
    pub debounce_ms: u64,
}

#[cfg(feature = "control")]
impl ControlArgs {
    /// Provider bootstrap configuration.
    pub fn provider_config(&self) -> ProviderLaunchConfig {
        ProviderLaunchConfig {
            file_paths: self.file_providers.clone(),
            certificate_dir: self.cert_dir.clone(),
            provider_debounce: Duration::from_millis(self.debounce_ms.max(1)),
            docker: self.docker_provider.then(|| DockerLaunchConfig {
                mode: self.docker_mode.into(),
                swarm_endpoint_mode: self.swarm_endpoint_mode.into(),
                network: self.docker_network.clone(),
                use_bind_port_ip: self.docker_bind_port_ip,
                fallback_node_ip: self.fallback_node_ip,
                http_listen: self
                    .docker_http_listen
                    .clone()
                    .unwrap_or_else(|| "0.0.0.0:80".to_owned()),
                https_listen: self.docker_https_listen.clone(),
                reconcile_interval: Duration::from_secs(self.docker_reconcile_seconds.max(1)),
            }),
        }
    }

    /// Aggregator debounce settings.
    pub fn aggregator_config(&self) -> AggregatorConfig {
        AggregatorConfig {
            debounce: Duration::from_millis(self.debounce_ms),
        }
    }
}

/// Access-log output format exposed by the CLI.
#[cfg(feature = "proxy")]
#[derive(Debug, Clone, Copy, Default, ValueEnum)]
pub enum AccessLogFormatArg {
    /// Human-readable key=value log lines.
    #[default]
    Text,
    /// Single-line JSON objects.
    Json,
}

#[cfg(feature = "proxy")]
impl From<AccessLogFormatArg> for AccessLogFormat {
    fn from(value: AccessLogFormatArg) -> Self {
        match value {
            AccessLogFormatArg::Text => Self::Text,
            AccessLogFormatArg::Json => Self::Json,
        }
    }
}

/// Data-plane process arguments.
#[cfg(feature = "proxy")]
#[derive(Debug, Clone, Args)]
pub struct ProxyArgs {
    /// ConfigSync control endpoint used by the proxy.
    #[arg(long, default_value = "tcp://127.0.0.1:50051", value_parser = parse_endpoint)]
    pub control_endpoint: Endpoint,
    /// Proxy traffic listen address.
    #[arg(long, default_value = "0.0.0.0:8080")]
    pub listen: SocketAddr,
    /// Optional HTTPS/websecure cold-start listener.
    #[arg(long)]
    pub https_listen: Option<SocketAddr>,
    /// Optional proxy admin listen address reserved for future integration.
    #[arg(long)]
    pub admin_listen: Option<SocketAddr>,
    /// Stable proxy client identity.
    #[arg(long, default_value = "roger-proxy")]
    pub client_id: String,
    /// Static cold-start listener ID expected in control-plane snapshots.
    #[arg(long, default_value = "web")]
    pub listener_id: String,
    /// Optional last-known-good snapshot cache.
    #[arg(long)]
    pub cache_path: Option<PathBuf>,
    /// Optional Pingora engine YAML configuration file.
    #[arg(long)]
    pub pingora_conf: Option<PathBuf>,
    /// Override Pingora worker thread count (CLI > pingora-conf > default).
    #[arg(long)]
    pub threads: Option<usize>,
    /// Override Pingora upstream keepalive pool size (CLI > pingora-conf > default).
    #[arg(long)]
    pub pool_size: Option<usize>,
    /// Override Pingora graceful shutdown grace period in seconds.
    #[arg(long)]
    pub grace_period_seconds: Option<u64>,
    /// Enable per-request access logging to stdout (pass `--access-log false` to disable).
    #[arg(long, default_value_t = true, action = clap::ArgAction::Set)]
    pub access_log: bool,
    /// Access-log output format.
    #[arg(long, value_enum, default_value_t)]
    pub access_log_format: AccessLogFormatArg,
}

#[cfg(feature = "proxy")]
impl ProxyArgs {
    /// Data-plane bootstrap configuration.
    pub fn runtime_config(&self) -> ProxyRuntimeConfig {
        ProxyRuntimeConfig {
            control_endpoint: self.control_endpoint.clone(),
            listen: self.listen,
            https_listen: self.https_listen,
            admin_listen: self.admin_listen,
            client_id: self.client_id.clone(),
            listener_id: self.listener_id.clone(),
            cache_path: self.cache_path.clone(),
            pingora_conf: self.pingora_conf.clone(),
            threads: self.threads,
            pool_size: self.pool_size,
            grace_period_seconds: self.grace_period_seconds,
            access_log: self.access_log,
            access_log_format: self.access_log_format,
        }
    }
}

/// Standalone arguments for control plus proxy in one process.
#[cfg(all(feature = "control", feature = "proxy"))]
#[derive(Debug, Clone, Args)]
pub struct StandaloneArgs {
    /// Unix socket shared by control and proxy.
    #[arg(long, default_value = "/tmp/roger-control.sock")]
    pub control_socket: PathBuf,
    /// Admin HTTP listen address.
    #[arg(long, default_value = "127.0.0.1:9090")]
    pub admin_listen: SocketAddr,
    /// Proxy traffic listen address.
    #[arg(long, default_value = "0.0.0.0:8080")]
    pub listen: SocketAddr,
    /// Optional HTTPS/websecure cold-start listener.
    #[arg(long)]
    pub https_listen: Option<SocketAddr>,
    /// YAML file provider configuration paths.
    #[arg(long = "file-provider")]
    pub file_providers: Vec<PathBuf>,
    /// PEM certificate and private-key directory.
    #[arg(long)]
    pub cert_dir: Option<PathBuf>,
    /// Enable Docker-provider discovery using Docker CLI environment/context.
    #[arg(long)]
    pub docker_provider: bool,
    /// Docker standalone or Swarm discovery mode.
    #[arg(long, value_enum, default_value_t)]
    pub docker_mode: DockerModeArg,
    /// Swarm endpoint strategy.
    #[arg(long, value_enum, default_value_t)]
    pub swarm_endpoint_mode: SwarmEndpointModeArg,
    /// Preferred Docker network.
    #[arg(long)]
    pub docker_network: Option<String>,
    /// Prefer published host bindings over container/task addresses.
    #[arg(long)]
    pub docker_bind_port_ip: bool,
    /// Address used for host-network and unspecified Docker addresses.
    #[arg(long)]
    pub fallback_node_ip: Option<IpAddr>,
    /// Override the Docker HTTP listener; defaults to the proxy listen address.
    #[arg(long)]
    pub docker_http_listen: Option<String>,
    /// Listener address emitted for Docker TLS routes.
    #[arg(long, default_value = "0.0.0.0:443")]
    pub docker_https_listen: String,
    /// Docker standalone reconciliation and Swarm polling interval.
    #[arg(long, default_value_t = 60)]
    pub docker_reconcile_seconds: u64,
    /// Provider and aggregate merge debounce period.
    #[arg(long, default_value_t = 200)]
    pub debounce_ms: u64,
    /// Optional last-known-good proxy snapshot cache.
    #[arg(long)]
    pub cache_path: Option<PathBuf>,
    /// Optional Pingora engine YAML configuration file.
    #[arg(long)]
    pub pingora_conf: Option<PathBuf>,
    /// Override Pingora worker thread count (CLI > pingora-conf > default).
    #[arg(long)]
    pub threads: Option<usize>,
    /// Override Pingora upstream keepalive pool size (CLI > pingora-conf > default).
    #[arg(long)]
    pub pool_size: Option<usize>,
    /// Override Pingora graceful shutdown grace period in seconds.
    #[arg(long)]
    pub grace_period_seconds: Option<u64>,
    /// Enable per-request access logging to stdout (pass `--access-log false` to disable).
    #[arg(long, default_value_t = true, action = clap::ArgAction::Set)]
    pub access_log: bool,
    /// Access-log output format.
    #[arg(long, value_enum, default_value_t)]
    pub access_log_format: AccessLogFormatArg,
}

/// Provider startup configuration passed to the integration hook.
#[cfg(feature = "control")]
#[derive(Debug, Clone)]
pub struct ProviderLaunchConfig {
    /// YAML file provider configuration paths.
    pub file_paths: Vec<PathBuf>,
    /// PEM certificate and private-key directory.
    pub certificate_dir: Option<PathBuf>,
    /// Provider-internal filesystem debounce.
    pub provider_debounce: Duration,
    /// Optional Docker provider.
    pub docker: Option<DockerLaunchConfig>,
}

/// Docker provider startup configuration.
#[cfg(feature = "control")]
#[derive(Debug, Clone)]
pub struct DockerLaunchConfig {
    /// Discovery mode.
    pub mode: DockerMode,
    /// Swarm endpoint strategy.
    pub swarm_endpoint_mode: SwarmEndpointMode,
    /// Preferred Docker network.
    pub network: Option<String>,
    /// Prefer published host bindings.
    pub use_bind_port_ip: bool,
    /// Fallback node address.
    pub fallback_node_ip: Option<IpAddr>,
    /// Listen address emitted for HTTP routes.
    pub http_listen: String,
    /// Listen address emitted for TLS routes.
    pub https_listen: String,
    /// Poll/reconcile interval.
    pub reconcile_interval: Duration,
}

/// Proxy startup configuration passed to the integration hook.
#[cfg(feature = "proxy")]
#[derive(Debug, Clone)]
pub struct ProxyRuntimeConfig {
    /// ConfigSync control endpoint.
    pub control_endpoint: Endpoint,
    /// Proxy traffic listen address.
    pub listen: SocketAddr,
    /// Optional HTTPS/websecure listener.
    pub https_listen: Option<SocketAddr>,
    /// Optional proxy admin address reserved for future integration.
    pub admin_listen: Option<SocketAddr>,
    /// Stable client identity.
    pub client_id: String,
    /// Static listener ID.
    pub listener_id: String,
    /// Optional last-known-good cache.
    pub cache_path: Option<PathBuf>,
    /// Optional Pingora engine YAML configuration file.
    pub pingora_conf: Option<PathBuf>,
    /// Override Pingora worker thread count.
    pub threads: Option<usize>,
    /// Override Pingora upstream keepalive pool size.
    pub pool_size: Option<usize>,
    /// Override Pingora graceful shutdown grace period in seconds.
    pub grace_period_seconds: Option<u64>,
    /// Enable per-request access logging.
    pub access_log: bool,
    /// Access-log output format.
    pub access_log_format: AccessLogFormatArg,
}

/// Integration seam retained for tests and alternate process composition.
pub trait RuntimeHooks: Send + Sync {
    /// Starts provider aggregation and returns its background tasks.
    #[cfg(feature = "control")]
    fn start_providers(
        &self,
        config: &ProviderLaunchConfig,
        aggregator: AggregatorConfig,
        snapshots: watch::Sender<Option<Arc<CompiledSnapshot>>>,
        shutdown: watch::Receiver<bool>,
    ) -> Result<Vec<RuntimeTask>, CliError>;

    /// Starts the data-plane proxy and returns its background tasks.
    #[cfg(feature = "proxy")]
    fn start_proxy(
        &self,
        config: &ProxyRuntimeConfig,
        shutdown: watch::Receiver<bool>,
    ) -> Result<Vec<RuntimeTask>, CliError>;
}

/// Background task that reports runtime startup failures.
pub type RuntimeTask = JoinHandle<Result<(), CliError>>;

/// Production provider and Pingora integration.
pub struct IntegratedRuntimeHooks;

impl RuntimeHooks for IntegratedRuntimeHooks {
    #[cfg(feature = "control")]
    fn start_providers(
        &self,
        config: &ProviderLaunchConfig,
        aggregator_config: AggregatorConfig,
        snapshots: watch::Sender<Option<Arc<CompiledSnapshot>>>,
        shutdown: watch::Receiver<bool>,
    ) -> Result<Vec<RuntimeTask>, CliError> {
        let providers = build_providers(config)?;
        let aggregator = Aggregator::new(providers, aggregator_config)?;
        let mut source = aggregator.subscribe();
        let aggregator_shutdown = shutdown.clone();
        let aggregator_task = tokio::spawn(async move {
            aggregator
                .run(aggregator_shutdown)
                .await
                .map_err(CliError::Aggregator)
        });
        let bridge_task = tokio::spawn(async move {
            while source.changed().await.is_ok() {
                let snapshot = source.borrow().clone();
                if let Some(snapshot) = snapshot {
                    let _ = snapshots.send(Some(snapshot));
                }
            }
            Ok(())
        });
        Ok(vec![aggregator_task, bridge_task])
    }

    #[cfg(feature = "proxy")]
    fn start_proxy(
        &self,
        config: &ProxyRuntimeConfig,
        shutdown: watch::Receiver<bool>,
    ) -> Result<Vec<RuntimeTask>, CliError> {
        let config = config.clone();
        Ok(vec![tokio::spawn(async move {
            if *shutdown.borrow() {
                return Ok(());
            }

            let mut sync = ConfigSyncConfig::new(
                config.control_endpoint.to_string(),
                config.client_id.clone(),
            );
            sync.cache_path = config.cache_path.clone();
            let mut data_plane = DataPlaneConfig::new(sync);
            data_plane.service_name = format!("roger-{}", config.client_id);
            data_plane.engine.conf_path = config.pingora_conf.clone();
            data_plane.engine.threads = config.threads;
            data_plane.engine.upstream_keepalive_pool_size = config.pool_size;
            data_plane.engine.grace_period_seconds = config.grace_period_seconds;
            data_plane.access_log = AccessLogConfig {
                enabled: config.access_log,
                format: config.access_log_format.into(),
            };
            data_plane.static_listeners.push(StaticListenerConfig::new(
                config.listener_id,
                config.listen.to_string(),
                ListenerProtocol::Http,
            ));
            if let Some(https_listen) = config.https_listen {
                data_plane.static_listeners.push(StaticListenerConfig::new(
                    "websecure",
                    https_listen.to_string(),
                    ListenerProtocol::Https,
                ));
            }

            let prepared = DataPlane::new(data_plane)
                .bootstrap()
                .await
                .map_err(|error| CliError::Proxy(error.to_string()))?;
            let handle = prepared
                .spawn_background()
                .map_err(|error| CliError::Proxy(error.to_string()))?;
            wait_for_shutdown(shutdown).await;
            drop(handle);
            Ok(())
        })])
    }
}

/// CLI/runtime error.
#[derive(Debug, Error)]
pub enum CliError {
    /// Control-plane service failed.
    #[cfg(feature = "control")]
    #[error(transparent)]
    Control(#[from] ControlError),
    /// Provider aggregation failed.
    #[cfg(feature = "control")]
    #[error(transparent)]
    Aggregator(#[from] AggregatorError),
    /// Socket binding or filesystem operation failed.
    #[error(transparent)]
    Io(#[from] std::io::Error),
    /// Background task failed.
    #[error("background task failed: {0}")]
    Task(#[from] tokio::task::JoinError),
    /// Runtime configuration is invalid.
    #[error("invalid runtime configuration: {0}")]
    Configuration(String),
    /// Pingora data plane failed.
    #[cfg(feature = "proxy")]
    #[error("data plane failed: {0}")]
    Proxy(String),
}

/// Executes the selected process mode with injected integration hooks.
pub async fn run(
    cli: Cli,
    shutdown: watch::Receiver<bool>,
    hooks: Arc<dyn RuntimeHooks>,
) -> Result<(), CliError> {
    match cli.command {
        #[cfg(feature = "control")]
        Command::Control(args) => run_control(args, shutdown, hooks).await,
        #[cfg(feature = "proxy")]
        Command::Proxy(args) => run_proxy(args, shutdown, hooks).await,
        #[cfg(all(feature = "control", feature = "proxy"))]
        Command::Standalone(args) => run_standalone(args, shutdown, hooks).await,
    }
}

#[cfg(feature = "control")]
async fn run_control(
    args: ControlArgs,
    shutdown: watch::Receiver<bool>,
    hooks: Arc<dyn RuntimeHooks>,
) -> Result<(), CliError> {
    let (snapshot_tx, snapshot_rx) = watch::channel(None);
    let hub = SyncHub::new(snapshot_rx);
    let mut tasks = hooks.start_providers(
        &args.provider_config(),
        args.aggregator_config(),
        snapshot_tx,
        shutdown.clone(),
    )?;
    let grpc = tokio::spawn({
        let endpoint = args.listen.to_string();
        let hub = hub.clone();
        let shutdown = shutdown.clone();
        async move { serve_grpc(&endpoint, hub, shutdown).await }
    });
    let admin = tokio::spawn({
        let hub = hub.clone();
        let shutdown = shutdown.clone();
        async move {
            let listener = tokio::net::TcpListener::bind(args.admin_listen).await?;
            serve_admin(listener, hub, shutdown).await
        }
    });
    tasks.push(lift_control_task(grpc));
    tasks.push(lift_control_task(admin));
    supervise(shutdown, tasks).await
}

#[cfg(feature = "proxy")]
async fn run_proxy(
    args: ProxyArgs,
    shutdown: watch::Receiver<bool>,
    hooks: Arc<dyn RuntimeHooks>,
) -> Result<(), CliError> {
    let tasks = hooks.start_proxy(&args.runtime_config(), shutdown.clone())?;
    supervise(shutdown, tasks).await
}

#[cfg(all(feature = "control", feature = "proxy"))]
async fn run_standalone(
    args: StandaloneArgs,
    shutdown: watch::Receiver<bool>,
    hooks: Arc<dyn RuntimeHooks>,
) -> Result<(), CliError> {
    let control = ControlArgs {
        listen: Endpoint::Unix(args.control_socket.clone()),
        admin_listen: args.admin_listen,
        file_providers: args.file_providers,
        cert_dir: args.cert_dir,
        docker_provider: args.docker_provider,
        docker_mode: args.docker_mode,
        swarm_endpoint_mode: args.swarm_endpoint_mode,
        docker_network: args.docker_network,
        docker_bind_port_ip: args.docker_bind_port_ip,
        fallback_node_ip: args.fallback_node_ip,
        docker_http_listen: args
            .docker_http_listen
            .or_else(|| Some(args.listen.to_string())),
        docker_https_listen: args.docker_https_listen,
        docker_reconcile_seconds: args.docker_reconcile_seconds,
        debounce_ms: args.debounce_ms,
    };
    let proxy = ProxyArgs {
        control_endpoint: Endpoint::Unix(args.control_socket),
        listen: args.listen,
        https_listen: args.https_listen,
        admin_listen: None,
        client_id: "roger-standalone-proxy".to_owned(),
        listener_id: "web".to_owned(),
        cache_path: args.cache_path,
        pingora_conf: args.pingora_conf,
        threads: args.threads,
        pool_size: args.pool_size,
        grace_period_seconds: args.grace_period_seconds,
        access_log: args.access_log,
        access_log_format: args.access_log_format,
    };

    let (snapshot_tx, snapshot_rx) = watch::channel(None);
    let hub = SyncHub::new(snapshot_rx);
    let mut tasks = hooks.start_providers(
        &control.provider_config(),
        control.aggregator_config(),
        snapshot_tx,
        shutdown.clone(),
    )?;
    tasks.extend(hooks.start_proxy(&proxy.runtime_config(), shutdown.clone())?);

    let grpc = tokio::spawn({
        let endpoint = control.listen.to_string();
        let hub = hub.clone();
        let shutdown = shutdown.clone();
        async move { serve_grpc(&endpoint, hub, shutdown).await }
    });
    let admin = tokio::spawn({
        let hub = hub.clone();
        let shutdown = shutdown.clone();
        async move {
            let listener = tokio::net::TcpListener::bind(control.admin_listen).await?;
            serve_admin(listener, hub, shutdown).await
        }
    });
    tasks.push(lift_control_task(grpc));
    tasks.push(lift_control_task(admin));
    supervise(shutdown, tasks).await
}

#[cfg(feature = "control")]
fn lift_control_task(task: JoinHandle<Result<(), ControlError>>) -> RuntimeTask {
    tokio::spawn(async move {
        match task.await {
            Ok(Ok(())) => Ok(()),
            Ok(Err(error)) => Err(CliError::Control(error)),
            Err(error) => Err(CliError::Task(error)),
        }
    })
}

async fn supervise(
    shutdown: watch::Receiver<bool>,
    tasks: Vec<RuntimeTask>,
) -> Result<(), CliError> {
    let mut tasks_set = JoinSet::<Result<(), CliError>>::new();
    for task in tasks {
        tasks_set.spawn(async move { task.await.map_err(CliError::Task)? });
    }
    if tasks_set.is_empty() {
        wait_for_shutdown(shutdown).await;
        return Ok(());
    }

    let completion = tokio::select! {
        _ = wait_for_shutdown(shutdown) => {
            let _ = tokio::time::timeout(Duration::from_secs(5), async {
                while tasks_set.join_next().await.is_some() {}
            })
            .await;
            tasks_set.abort_all();
            return Ok(());
        }
        result = tasks_set.join_next() => result,
    };
    tasks_set.abort_all();
    match completion {
        Some(Ok(result)) => result,
        Some(Err(error)) => Err(CliError::Task(error)),
        None => Ok(()),
    }
}

#[cfg(feature = "control")]
fn build_providers(config: &ProviderLaunchConfig) -> Result<Vec<ProviderRef>, CliError> {
    let mut providers: Vec<ProviderRef> = Vec::new();

    if config.file_paths.len() > 1 && config.certificate_dir.is_some() {
        return Err(CliError::Configuration(
            "--cert-dir currently requires at most one --file-provider".to_owned(),
        ));
    }

    if config.file_paths.is_empty() {
        if let Some(certificate_dir) = &config.certificate_dir {
            let provider = FileProvider::new(FileProviderConfig {
                provider_id: "file".to_owned(),
                config_path: None,
                certificate_dir: Some(certificate_dir.clone()),
                debounce: config.provider_debounce,
            })
            .map_err(|error| CliError::Configuration(error.to_string()))?;
            providers.push(Arc::new(provider));
        }
    } else {
        for (index, path) in config.file_paths.iter().enumerate() {
            let provider_id = if index == 0 {
                "file".to_owned()
            } else {
                format!("file-{}", index + 1)
            };
            let provider = FileProvider::new(FileProviderConfig {
                provider_id,
                config_path: Some(path.clone()),
                certificate_dir: (index == 0)
                    .then(|| config.certificate_dir.clone())
                    .flatten(),
                debounce: config.provider_debounce,
            })
            .map_err(|error| CliError::Configuration(error.to_string()))?;
            providers.push(Arc::new(provider));
        }
    }

    if let Some(docker) = &config.docker {
        let provider = DockerProvider::new(DockerProviderConfig {
            provider_id: "docker".to_owned(),
            mode: docker.mode,
            swarm_endpoint_mode: docker.swarm_endpoint_mode,
            network: docker.network.clone(),
            use_bind_port_ip: docker.use_bind_port_ip,
            fallback_node_ip: docker.fallback_node_ip,
            http_listen: docker.http_listen.clone(),
            https_listen: docker.https_listen.clone(),
            reconcile_interval: docker.reconcile_interval,
            ..DockerProviderConfig::default()
        })
        .map_err(|error| CliError::Configuration(error.to_string()))?;
        providers.push(Arc::new(provider));
    }

    if providers.is_empty() {
        return Err(CliError::Configuration(
            "configure at least one --file-provider, --cert-dir, or --docker-provider".to_owned(),
        ));
    }
    Ok(providers)
}

fn parse_endpoint(value: &str) -> Result<Endpoint, String> {
    value
        .parse()
        .map_err(|error: EndpointParseError| error.to_string())
}

async fn wait_for_shutdown(mut shutdown: watch::Receiver<bool>) {
    if *shutdown.borrow() {
        return;
    }
    while shutdown.changed().await.is_ok() {
        if *shutdown.borrow() {
            return;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_control_endpoint_without_control_dependency() {
        assert_eq!(
            "tcp://127.0.0.1:50051"
                .parse::<Endpoint>()
                .expect("TCP endpoint"),
            Endpoint::Tcp("127.0.0.1:50051".to_owned())
        );
        assert_eq!(
            "unix:///tmp/roger.sock"
                .parse::<Endpoint>()
                .expect("Unix endpoint"),
            Endpoint::Unix(PathBuf::from("/tmp/roger.sock"))
        );
    }

    #[cfg(feature = "control")]
    #[test]
    fn parses_control_cli_and_provider_controls() {
        let cli = Cli::try_parse_from([
            "roger",
            "control",
            "--listen",
            "unix:///tmp/control.sock",
            "--docker-provider",
            "--docker-mode",
            "swarm",
            "--fallback-node-ip",
            "192.0.2.10",
        ])
        .expect("control CLI");
        match cli.command {
            Command::Control(args) => {
                assert_eq!(
                    args.listen,
                    Endpoint::Unix(PathBuf::from("/tmp/control.sock"))
                );
                assert!(args.docker_provider);
                assert!(matches!(args.docker_mode, DockerModeArg::Swarm));
                assert_eq!(
                    args.fallback_node_ip,
                    Some("192.0.2.10".parse().expect("IP address"))
                );
            }
            _ => panic!("expected control command"),
        }
    }

    #[cfg(feature = "proxy")]
    #[test]
    fn parses_proxy_cli_cache_and_https_listener() {
        let cli = Cli::try_parse_from([
            "roger",
            "proxy",
            "--control-endpoint",
            "tcp://127.0.0.1:50051",
            "--https-listen",
            "127.0.0.1:18443",
            "--cache-path",
            "/tmp/roger-cache.json",
        ])
        .expect("proxy CLI");
        match cli.command {
            Command::Proxy(args) => {
                assert_eq!(
                    args.cache_path,
                    Some(PathBuf::from("/tmp/roger-cache.json"))
                );
                assert_eq!(
                    args.https_listen,
                    Some("127.0.0.1:18443".parse().expect("HTTPS address"))
                );
            }
            _ => panic!("expected proxy command"),
        }
    }

    #[cfg(all(feature = "control", feature = "proxy"))]
    #[test]
    fn parses_standalone_cli() {
        let cli = Cli::try_parse_from([
            "roger",
            "standalone",
            "--control-socket",
            "/tmp/roger-test.sock",
            "--listen",
            "127.0.0.1:18080",
            "--https-listen",
            "127.0.0.1:18443",
            "--file-provider",
            "/etc/roger.yaml",
            "--cert-dir",
            "/etc/roger/certs",
        ])
        .expect("standalone CLI");
        match cli.command {
            Command::Standalone(args) => {
                assert_eq!(args.control_socket, PathBuf::from("/tmp/roger-test.sock"));
                assert_eq!(
                    args.listen,
                    "127.0.0.1:18080".parse().expect("socket address")
                );
                assert_eq!(
                    args.https_listen,
                    Some("127.0.0.1:18443".parse().expect("HTTPS address"))
                );
                assert_eq!(args.file_providers.len(), 1);
                assert_eq!(args.cert_dir, Some(PathBuf::from("/etc/roger/certs")));
            }
            _ => panic!("expected standalone command"),
        }
    }

    #[cfg(feature = "proxy")]
    #[tokio::test]
    async fn proxy_mode_exits_when_shutdown_is_requested() {
        let cli = Cli::try_parse_from(["roger", "proxy"]).expect("proxy CLI");
        let (_shutdown_tx, shutdown_rx) = watch::channel(true);
        tokio::time::timeout(
            Duration::from_secs(1),
            run(cli, shutdown_rx, Arc::new(IntegratedRuntimeHooks)),
        )
        .await
        .expect("graceful shutdown deadline")
        .expect("graceful shutdown");
    }
}
