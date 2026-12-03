//! Command-line configuration and process lifecycle for Roger.

use std::{net::SocketAddr, path::PathBuf, sync::Arc, time::Duration};

use clap::{Args, Parser, Subcommand};
use roger_control::{
    AggregatorConfig, CompiledSnapshot, ControlError, ListenEndpoint, SyncHub, serve_admin,
    serve_grpc, wait_for_shutdown,
};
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

/// Control-plane process arguments.
#[derive(Debug, Clone, Args)]
pub struct ControlArgs {
    /// ConfigSync gRPC endpoint.
    #[arg(long, default_value = "tcp://127.0.0.1:50051", value_parser = parse_control_endpoint)]
    pub listen: ListenEndpoint,
    /// Admin HTTP listen address.
    #[arg(long, default_value = "127.0.0.1:9090")]
    pub admin_listen: SocketAddr,
    /// File provider configuration paths.
    #[arg(long = "file-provider")]
    pub file_providers: Vec<PathBuf>,
    /// Docker provider socket or endpoint.
    #[arg(long = "docker-provider")]
    pub docker_providers: Vec<String>,
    /// Merged configuration debounce period.
    #[arg(long, default_value_t = 200)]
    pub debounce_ms: u64,
}

impl ControlArgs {
    /// Provider bootstrap configuration.
    pub fn provider_config(&self) -> ProviderLaunchConfig {
        ProviderLaunchConfig {
            file_paths: self.file_providers.clone(),
            docker_endpoints: self.docker_providers.clone(),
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
    /// Optional proxy admin listen address.
    #[arg(long)]
    pub admin_listen: Option<SocketAddr>,
    /// Stable proxy client identity.
    #[arg(long, default_value = "roger-proxy")]
    pub client_id: String,
}

impl ProxyArgs {
    /// Data-plane bootstrap configuration.
    pub fn runtime_config(&self) -> ProxyRuntimeConfig {
        ProxyRuntimeConfig {
            control_endpoint: self.control_endpoint.clone(),
            listen: self.listen,
            admin_listen: self.admin_listen,
            client_id: self.client_id.clone(),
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
    /// File provider configuration paths.
    #[arg(long = "file-provider")]
    pub file_providers: Vec<PathBuf>,
    /// Docker provider socket or endpoint.
    #[arg(long = "docker-provider")]
    pub docker_providers: Vec<String>,
    /// Merged configuration debounce period.
    #[arg(long, default_value_t = 200)]
    pub debounce_ms: u64,
}

/// Provider startup configuration passed to the integration hook.
#[derive(Debug, Clone, Default)]
pub struct ProviderLaunchConfig {
    /// File provider configuration paths.
    pub file_paths: Vec<PathBuf>,
    /// Docker provider endpoints.
    pub docker_endpoints: Vec<String>,
}

/// Proxy startup configuration passed to the integration hook.
#[derive(Debug, Clone)]
pub struct ProxyRuntimeConfig {
    /// ConfigSync control endpoint.
    pub control_endpoint: ListenEndpoint,
    /// Proxy traffic listen address.
    pub listen: SocketAddr,
    /// Optional proxy admin address.
    pub admin_listen: Option<SocketAddr>,
    /// Stable client identity.
    pub client_id: String,
}

/// Integration seam for provider and proxy implementations landing from other agents.
pub trait RuntimeHooks: Send + Sync {
    /// Starts provider aggregation and returns its background tasks.
    fn start_providers(
        &self,
        config: &ProviderLaunchConfig,
        aggregator: AggregatorConfig,
        snapshots: watch::Sender<Option<Arc<CompiledSnapshot>>>,
        shutdown: watch::Receiver<bool>,
    ) -> Result<Vec<JoinHandle<()>>, CliError>;

    /// Starts the data-plane proxy and returns its background tasks.
    fn start_proxy(
        &self,
        config: &ProxyRuntimeConfig,
        shutdown: watch::Receiver<bool>,
    ) -> Result<Vec<JoinHandle<()>>, CliError>;
}

/// Placeholder hook used until provider and proxy crates are integrated.
pub struct PlaceholderRuntimeHooks;

impl RuntimeHooks for PlaceholderRuntimeHooks {
    fn start_providers(
        &self,
        config: &ProviderLaunchConfig,
        _aggregator: AggregatorConfig,
        snapshots: watch::Sender<Option<Arc<CompiledSnapshot>>>,
        shutdown: watch::Receiver<bool>,
    ) -> Result<Vec<JoinHandle<()>>, CliError> {
        let file_count = config.file_paths.len();
        let docker_count = config.docker_endpoints.len();
        let task = tokio::spawn(async move {
            let _snapshots = snapshots;
            if file_count > 0 || docker_count > 0 {
                eprintln!(
                    "provider integration is not connected yet; requests retained: file={}, docker={}",
                    file_count, docker_count
                );
            }
            wait_for_shutdown(shutdown).await;
        });
        Ok(vec![task])
    }

    fn start_proxy(
        &self,
        config: &ProxyRuntimeConfig,
        shutdown: watch::Receiver<bool>,
    ) -> Result<Vec<JoinHandle<()>>, CliError> {
        eprintln!(
            "proxy integration is pending: listen={}, control={}, client_id={}",
            config.listen, config.control_endpoint, config.client_id
        );
        Ok(vec![tokio::spawn(async move {
            wait_for_shutdown(shutdown).await;
        })])
    }
}

/// CLI/runtime error.
#[derive(Debug, Error)]
pub enum CliError {
    /// Control-plane service failed.
    #[error(transparent)]
    Control(#[from] ControlError),
    /// Socket binding or filesystem operation failed.
    #[error(transparent)]
    Io(#[from] std::io::Error),
    /// Background task failed.
    #[error("background task failed: {0}")]
    Task(#[from] tokio::task::JoinError),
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
    let provider_tasks = hooks.start_providers(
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

    let result = supervise(shutdown, vec![grpc, admin]).await;
    stop_tasks(provider_tasks).await;
    result
}

async fn run_proxy(
    args: ProxyArgs,
    shutdown: watch::Receiver<bool>,
    hooks: Arc<dyn RuntimeHooks>,
) -> Result<(), CliError> {
    let tasks = hooks.start_proxy(&args.runtime_config(), shutdown.clone())?;
    wait_for_shutdown(shutdown).await;
    stop_tasks(tasks).await;
    Ok(())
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
        docker_providers: args.docker_providers,
        debounce_ms: args.debounce_ms,
    };
    let proxy = ProxyArgs {
        control_endpoint: ListenEndpoint::Unix(args.control_socket),
        listen: args.listen,
        admin_listen: None,
        client_id: "roger-standalone-proxy".to_owned(),
    };

    let (snapshot_tx, snapshot_rx) = watch::channel(None);
    let hub = SyncHub::new(snapshot_rx);
    let provider_tasks = hooks.start_providers(
        &control.provider_config(),
        control.aggregator_config(),
        snapshot_tx,
        shutdown.clone(),
    )?;
    let proxy_tasks = hooks.start_proxy(&proxy.runtime_config(), shutdown.clone())?;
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

    let result = supervise(shutdown, vec![grpc, admin]).await;
    stop_tasks(provider_tasks).await;
    stop_tasks(proxy_tasks).await;
    result
}

async fn supervise(
    shutdown: watch::Receiver<bool>,
    services: Vec<JoinHandle<Result<(), ControlError>>>,
) -> Result<(), CliError> {
    if services.is_empty() {
        wait_for_shutdown(shutdown).await;
        return Ok(());
    }

    let mut tasks = JoinSet::<Result<(), CliError>>::new();
    for task in services {
        tasks.spawn(async move {
            match task.await {
                Ok(Ok(())) => Ok(()),
                Ok(Err(error)) => Err(CliError::Control(error)),
                Err(error) => Err(CliError::Task(error)),
            }
        });
    }

    let service = tokio::select! {
        _ = wait_for_shutdown(shutdown) => {
            let _ = tokio::time::timeout(Duration::from_secs(5), async {
                while tasks.join_next().await.is_some() {}
            })
            .await;
            tasks.abort_all();
            return Ok(());
        }
        result = tasks.join_next() => result,
    };
    tasks.abort_all();
    match service {
        Some(Ok(result)) => result,
        Some(Err(error)) => Err(CliError::Task(error)),
        None => Ok(()),
    }
}

async fn stop_tasks(mut tasks: Vec<JoinHandle<()>>) {
    for mut task in tasks.drain(..) {
        if tokio::time::timeout(Duration::from_secs(1), &mut task)
            .await
            .is_err()
        {
            task.abort();
        }
    }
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
    fn parses_all_cli_modes_and_shared_uds_default() {
        let cli = Cli::try_parse_from([
            "roger",
            "standalone",
            "--control-socket",
            "/tmp/roger-test.sock",
            "--listen",
            "127.0.0.1:18080",
            "--file-provider",
            "/etc/roger.yaml",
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
            }
            _ => panic!("expected standalone command"),
        }

        let cli = Cli::try_parse_from([
            "roger",
            "control",
            "--listen",
            "unix:///tmp/control.sock",
            "--docker-provider",
            "unix:///var/run/docker.sock",
        ])
        .expect("control CLI");
        assert!(matches!(cli.command, Command::Control(_)));

        let cli = Cli::try_parse_from([
            "roger",
            "proxy",
            "--control-endpoint",
            "tcp://127.0.0.1:50051",
        ])
        .expect("proxy CLI");
        assert!(matches!(cli.command, Command::Proxy(_)));
    }

    #[tokio::test]
    async fn proxy_mode_exits_when_shutdown_is_requested() {
        let cli = Cli::try_parse_from(["roger", "proxy"]).expect("proxy CLI");
        let (_shutdown_tx, shutdown_rx) = watch::channel(true);
        tokio::time::timeout(
            Duration::from_secs(1),
            run(cli, shutdown_rx, Arc::new(PlaceholderRuntimeHooks)),
        )
        .await
        .expect("graceful shutdown deadline")
        .expect("graceful shutdown");
    }
}
