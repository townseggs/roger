//! Command-line configuration, runtime composition, and process lifecycle.

use std::{
    net::{IpAddr, SocketAddr},
    path::PathBuf,
    sync::Arc,
    time::Duration,
};

use clap::{Args, Parser, Subcommand, ValueEnum};
use roger_control::{
    Aggregator, AggregatorConfig, AggregatorError, CompiledSnapshot, ControlError, ListenEndpoint,
    ProviderRef, SyncHub, serve_admin, serve_grpc, wait_for_shutdown,
};
use roger_ir::ListenerProtocol;
use roger_provider_docker::{DockerMode, DockerProvider, DockerProviderConfig, SwarmEndpointMode};
use roger_provider_file::{FileProvider, FileProviderConfig};
use roger_proxy::{ConfigSyncConfig, DataPlane, DataPlaneConfig, StaticListenerConfig};
use thiserror::Error;
use tokio::{
    sync::watch,
    task::{JoinHandle, JoinSet},
};

pub use roger_control as control;
pub use roger_provider_docker as provider_docker;
pub use roger_provider_file as provider_file;
pub use roger_proxy as proxy;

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
    Standalone(StandaloneArgs),
    /// Run the control plane.
    Control(ControlArgs),
    /// Run the data-plane proxy.
    Proxy(ProxyArgs),
}

/// Docker discovery mode exposed by the CLI.
#[derive(Debug, Clone, Copy, Default, ValueEnum)]
pub enum DockerModeArg {
    /// Inspect local standalone containers.
    #[default]
    Standalone,
    /// Poll Swarm services and tasks.
    Swarm,
}

impl From<DockerModeArg> for DockerMode {
    fn from(value: DockerModeArg) -> Self {
        match value {
            DockerModeArg::Standalone => Self::Standalone,
            DockerModeArg::Swarm => Self::Swarm,
        }
    }
}

/// Swarm endpoint strategy exposed by the CLI.
#[derive(Debug, Clone, Copy, Default, ValueEnum)]
pub enum SwarmEndpointModeArg {
    /// Use service virtual IPs.
    Vip,
    /// Use individual task addresses.
    #[default]
    Task,
}

impl From<SwarmEndpointModeArg> for SwarmEndpointMode {
    fn from(value: SwarmEndpointModeArg) -> Self {
        match value {
            SwarmEndpointModeArg::Vip => Self::Vip,
            SwarmEndpointModeArg::Task => Self::Task,
        }
    }
}

/// Control-plane process arguments.
#[derive(Debug, Clone, Args)]
pub struct ControlArgs {
    /// ConfigSync gRPC endpoint.
    #[arg(long, default_value = "tcp://127.0.0.1:50051", value_parser = parse_control_endpoint)]
    pub listen: ListenEndpoint,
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

/// Data-plane process arguments.
#[derive(Debug, Clone, Args)]
pub struct ProxyArgs {
    /// ConfigSync control endpoint used by the proxy.
    #[arg(long, default_value = "tcp://127.0.0.1:50051", value_parser = parse_control_endpoint)]
    pub control_endpoint: ListenEndpoint,
    /// Proxy traffic listen address.
    #[arg(long, default_value = "0.0.0.0:8080")]
    pub listen: SocketAddr,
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
}

impl ProxyArgs {
    /// Data-plane bootstrap configuration.
    pub fn runtime_config(&self) -> ProxyRuntimeConfig {
        ProxyRuntimeConfig {
            control_endpoint: self.control_endpoint.clone(),
            listen: self.listen,
            admin_listen: self.admin_listen,
            client_id: self.client_id.clone(),
            listener_id: self.listener_id.clone(),
            cache_path: self.cache_path.clone(),
        }
    }
}

/// Standalone arguments for control plus proxy in one process.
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
}

/// Provider startup configuration passed to the integration hook.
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
#[derive(Debug, Clone)]
pub struct ProxyRuntimeConfig {
    /// ConfigSync control endpoint.
    pub control_endpoint: ListenEndpoint,
    /// Proxy traffic listen address.
    pub listen: SocketAddr,
    /// Optional proxy admin address reserved for future integration.
    pub admin_listen: Option<SocketAddr>,
    /// Stable client identity.
    pub client_id: String,
    /// Static listener ID.
    pub listener_id: String,
    /// Optional last-known-good cache.
    pub cache_path: Option<PathBuf>,
}

/// Integration seam retained for tests and alternate process composition.
pub trait RuntimeHooks: Send + Sync {
    /// Starts provider aggregation and returns its background tasks.
    fn start_providers(
        &self,
        config: &ProviderLaunchConfig,
        aggregator: AggregatorConfig,
        snapshots: watch::Sender<Option<Arc<CompiledSnapshot>>>,
        shutdown: watch::Receiver<bool>,
    ) -> Result<Vec<RuntimeTask>, CliError>;

    /// Starts the data-plane proxy and returns its background tasks.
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
            data_plane.static_listeners.push(StaticListenerConfig::new(
                config.listener_id,
                config.listen.to_string(),
                ListenerProtocol::Http,
            ));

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
    #[error(transparent)]
    Control(#[from] ControlError),
    /// Provider aggregation failed.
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
        Command::Control(args) => run_control(args, shutdown, hooks).await,
        Command::Proxy(args) => run_proxy(args, shutdown, hooks).await,
        Command::Standalone(args) => run_standalone(args, shutdown, hooks).await,
    }
}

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

async fn run_proxy(
    args: ProxyArgs,
    shutdown: watch::Receiver<bool>,
    hooks: Arc<dyn RuntimeHooks>,
) -> Result<(), CliError> {
    let tasks = hooks.start_proxy(&args.runtime_config(), shutdown.clone())?;
    supervise(shutdown, tasks).await
}

async fn run_standalone(
    args: StandaloneArgs,
    shutdown: watch::Receiver<bool>,
    hooks: Arc<dyn RuntimeHooks>,
) -> Result<(), CliError> {
    let control = ControlArgs {
        listen: ListenEndpoint::Unix(args.control_socket.clone()),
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
        control_endpoint: ListenEndpoint::Unix(args.control_socket),
        listen: args.listen,
        admin_listen: None,
        client_id: "roger-standalone-proxy".to_owned(),
        listener_id: "web".to_owned(),
        cache_path: args.cache_path,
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

fn parse_control_endpoint(value: &str) -> Result<ListenEndpoint, String> {
    value
        .parse()
        .map_err(|error: ControlError| error.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_all_cli_modes_and_provider_controls() {
        let cli = Cli::try_parse_from([
            "roger",
            "standalone",
            "--control-socket",
            "/tmp/roger-test.sock",
            "--listen",
            "127.0.0.1:18080",
            "--file-provider",
            "/etc/roger.yaml",
            "--cert-dir",
            "/etc/roger/certs",
            "--docker-provider",
            "--docker-mode",
            "swarm",
            "--fallback-node-ip",
            "192.0.2.10",
        ])
        .expect("standalone CLI");
        match cli.command {
            Command::Standalone(args) => {
                assert_eq!(args.control_socket, PathBuf::from("/tmp/roger-test.sock"));
                assert_eq!(
                    args.listen,
                    "127.0.0.1:18080".parse().expect("socket address")
                );
                assert_eq!(args.file_providers.len(), 1);
                assert_eq!(args.cert_dir, Some(PathBuf::from("/etc/roger/certs")));
                assert!(args.docker_provider);
                assert!(matches!(args.docker_mode, DockerModeArg::Swarm));
                assert_eq!(
                    args.fallback_node_ip,
                    Some("192.0.2.10".parse().expect("IP address"))
                );
            }
            _ => panic!("expected standalone command"),
        }

        let cli = Cli::try_parse_from([
            "roger",
            "control",
            "--listen",
            "unix:///tmp/control.sock",
            "--docker-provider",
        ])
        .expect("control CLI");
        assert!(matches!(cli.command, Command::Control(_)));

        let cli = Cli::try_parse_from([
            "roger",
            "proxy",
            "--control-endpoint",
            "tcp://127.0.0.1:50051",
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
            }
            _ => panic!("expected proxy command"),
        }
    }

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
