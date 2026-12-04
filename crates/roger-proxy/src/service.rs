//! Public data-plane startup facade used by `roger-cli`.

use std::{
    collections::BTreeSet,
    path::PathBuf,
    sync::Arc,
    sync::mpsc as std_mpsc,
    thread::{self, JoinHandle},
    time::Duration,
};

use pingora::{
    lb::{HealthCheckService, health_check::TcpHealthCheck},
    server::{Server, configuration::ServerConf},
    services::background::background_service,
};
use roger_ir::{CompiledIR, ListenerProtocol};

use crate::{
    AccessLogConfig, ConfigSyncConfig, ConfigSyncer, DataPlaneError, DynamicListenerManager,
    ProxyRuntime,
};

/// A listener bound before the first dynamic snapshot is available.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StaticListenerConfig {
    /// Stable listener ID expected in control-plane snapshots.
    pub id: String,
    /// Bind address such as `0.0.0.0:80`.
    pub address: String,
    /// HTTP or HTTPS protocol.
    pub protocol: ListenerProtocol,
}

impl StaticListenerConfig {
    /// Creates a static listener configuration.
    pub fn new(
        id: impl Into<String>,
        address: impl Into<String>,
        protocol: ListenerProtocol,
    ) -> Self {
        Self {
            id: id.into(),
            address: address.into(),
            protocol,
        }
    }
}

/// Engine-level Pingora configuration with three-level precedence:
/// CLI overrides > YAML file (`conf_path`) > Pingora defaults.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PingoraEngineConfig {
    /// Optional Pingora YAML configuration file.
    pub conf_path: Option<PathBuf>,
    /// Override `ServerConf.threads` (also applied to the dynamic LDS service).
    pub threads: Option<usize>,
    /// Override `ServerConf.upstream_keepalive_pool_size`.
    pub upstream_keepalive_pool_size: Option<usize>,
    /// Override `ServerConf.grace_period_seconds`.
    pub grace_period_seconds: Option<u64>,
}

impl PingoraEngineConfig {
    /// Resolves the effective Pingora [`ServerConf`] using precedence:
    /// explicit overrides > YAML file > defaults.
    pub fn resolve(&self) -> Result<ServerConf, DataPlaneError> {
        let mut conf = match &self.conf_path {
            Some(path) => ServerConf::load_from_yaml(path.to_string_lossy().as_ref())?,
            None => ServerConf::default(),
        };
        if let Some(threads) = self.threads {
            if threads == 0 {
                return Err(DataPlaneError::InvalidListener(
                    "Pingora threads must be greater than zero".to_owned(),
                ));
            }
            conf.threads = threads;
        }
        if let Some(pool_size) = self.upstream_keepalive_pool_size {
            conf.upstream_keepalive_pool_size = pool_size;
        }
        if let Some(grace_period_seconds) = self.grace_period_seconds {
            conf.grace_period_seconds = Some(grace_period_seconds);
        }
        Ok(conf)
    }
}

/// Runtime options for starting the Pingora data plane.
#[derive(Debug, Clone)]
pub struct DataPlaneConfig {
    /// Control-plane synchronization settings.
    pub sync: ConfigSyncConfig,
    /// Pingora engine settings (CLI overrides > YAML file > defaults).
    pub engine: PingoraEngineConfig,
    /// Per-request access-log configuration.
    pub access_log: AccessLogConfig,
    /// An optional embedded initial configuration.
    pub initial_ir: Option<CompiledIR>,
    /// Listeners available before the first snapshot. When present, the data
    /// plane can start with an empty route table and wait for hot updates.
    pub static_listeners: Vec<StaticListenerConfig>,
    /// Display name for the Pingora proxy service.
    pub service_name: String,
    /// Frequency of shared active TCP health checks.
    pub health_check_frequency: Duration,
}

impl DataPlaneConfig {
    /// Creates a data-plane configuration.
    pub fn new(sync: ConfigSyncConfig) -> Self {
        Self {
            sync,
            engine: PingoraEngineConfig::default(),
            access_log: AccessLogConfig::default(),
            initial_ir: None,
            static_listeners: Vec::new(),
            service_name: "roger-dataplane".to_owned(),
            health_check_frequency: Duration::from_secs(2),
        }
    }
}

/// A data plane that has not yet acquired its startup configuration.
pub struct DataPlane {
    runtime: ProxyRuntime,
    config: DataPlaneConfig,
}

impl DataPlane {
    /// Creates a data plane with an empty generation.
    pub fn new(config: DataPlaneConfig) -> Self {
        Self {
            runtime: ProxyRuntime::new(),
            config,
        }
    }

    /// Shared runtime state, useful for readiness checks and tests.
    pub fn runtime(&self) -> ProxyRuntime {
        self.runtime.clone()
    }

    /// Loads initial state and prepares listener bindings. This method never
    /// starts a Pingora runtime, so it is safe to call from an async context.
    pub async fn bootstrap(self) -> Result<PreparedDataPlane, DataPlaneError> {
        if let Some(ir) = self.config.initial_ir.clone() {
            let hash = roger_proto::compute_hash(&ir);
            self.runtime.apply_ir(ir, hash).await?;
        }

        let syncer = ConfigSyncer::new(self.runtime.clone(), self.config.sync.clone());
        syncer.bootstrap_with_listener_requirement(false).await?;

        let listeners = if self.runtime.snapshot().has_listeners() {
            self.runtime
                .snapshot()
                .listeners()
                .map(|listener| StaticListenerConfig {
                    id: listener.id().to_owned(),
                    address: listener.address().to_owned(),
                    protocol: listener.protocol(),
                })
                .collect::<Vec<_>>()
        } else {
            self.config.static_listeners.clone()
        };
        validate_listeners(&listeners)?;

        Ok(PreparedDataPlane {
            runtime: self.runtime,
            config: self.config,
            listeners,
        })
    }

    /// Bootstraps and runs Pingora in a dedicated OS thread. Call from a
    /// synchronous entry point, not directly from a Tokio worker.
    pub fn run_blocking(self) -> Result<(), DataPlaneError> {
        let (ready_tx, ready_rx) = std_mpsc::sync_channel(1);
        let worker = thread::Builder::new()
            .name("roger-dataplane-bootstrap".to_owned())
            .spawn(move || {
                let runtime = match tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                {
                    Ok(runtime) => runtime,
                    Err(error) => {
                        let _ = ready_tx.send(Err(DataPlaneError::Thread(error.to_string())));
                        return;
                    }
                };
                let prepared = match runtime.block_on(self.bootstrap()) {
                    Ok(prepared) => prepared,
                    Err(error) => {
                        let _ = ready_tx.send(Err(error));
                        return;
                    }
                };
                drop(runtime);
                match prepared.build_server() {
                    Ok(server) => {
                        if ready_tx.send(Ok(())).is_err() {
                            return;
                        }
                        server.run_forever()
                    }
                    Err(error) => {
                        let _ = ready_tx.send(Err(error));
                    }
                }
            })
            .map_err(|error| DataPlaneError::Thread(error.to_string()))?;

        let ready = ready_rx.recv().map_err(|_| {
            DataPlaneError::Thread("bootstrap thread exited unexpectedly".to_owned())
        })?;
        if let Err(error) = ready {
            let _ = worker.join();
            return Err(error);
        }
        worker
            .join()
            .map_err(|_| DataPlaneError::Thread("data-plane server thread panicked".to_owned()))?;
        Ok(())
    }
}

/// A fully bootstrapped data plane ready to bind listeners.
pub struct PreparedDataPlane {
    runtime: ProxyRuntime,
    config: DataPlaneConfig,
    listeners: Vec<StaticListenerConfig>,
}

impl PreparedDataPlane {
    /// Number of listeners that will be bound when the server starts.
    pub fn listener_count(&self) -> usize {
        self.listeners.len()
    }

    /// Starts Pingora on a dedicated OS thread and returns after the server
    /// object and its services have been constructed successfully.
    pub fn spawn_background(self) -> Result<DataPlaneHandle, DataPlaneError> {
        let (ready_tx, ready_rx) = std_mpsc::sync_channel(1);
        let worker = thread::Builder::new()
            .name("roger-dataplane".to_owned())
            .spawn(move || match self.build_server() {
                Ok(server) => {
                    if ready_tx.send(Ok(())).is_err() {
                        return;
                    }
                    server.run_forever()
                }
                Err(error) => {
                    let _ = ready_tx.send(Err(error));
                }
            })
            .map_err(|error| DataPlaneError::Thread(error.to_string()))?;

        match ready_rx
            .recv()
            .map_err(|_| DataPlaneError::Thread("server thread exited unexpectedly".to_owned()))?
        {
            Ok(()) => Ok(DataPlaneHandle { worker }),
            Err(error) => {
                let _ = worker.join();
                Err(error)
            }
        }
    }

    /// Runs Pingora in a dedicated OS thread and blocks the caller until the
    /// process exits.
    pub fn run_blocking(self) -> Result<(), DataPlaneError> {
        self.spawn_background()?.join()
    }

    fn build_server(&self) -> Result<Server, DataPlaneError> {
        let conf = self.config.engine.resolve()?;
        let mut server = Server::new_with_opt_and_conf(None, conf);
        server.bootstrap();

        let listener_manager = DynamicListenerManager::with_access_log(
            self.runtime.clone(),
            Arc::clone(&server.configuration),
            self.config.access_log,
        );
        let syncer = ConfigSyncer::with_listener_manager(
            self.runtime.clone(),
            self.config.sync.clone(),
            listener_manager.clone(),
        );

        let health_registry = self.runtime.health_registry();
        health_registry.set_health_check(TcpHealthCheck::new());
        let mut health = HealthCheckService::new(health_registry);
        health.health_check_frequency = Some(self.config.health_check_frequency);
        let mut lds = background_service("roger-lds", listener_manager);
        lds.threads = None;
        server.add_service(lds);
        server.add_service(background_service("roger-health-check", health));
        server.add_service(background_service("roger-config-sync", syncer));
        Ok(server)
    }
}

/// Handle for a Pingora server running on a dedicated OS thread.
pub struct DataPlaneHandle {
    worker: JoinHandle<()>,
}

impl DataPlaneHandle {
    /// Waits for the server thread. Normal Pingora shutdown exits the process
    /// before this method returns.
    pub fn join(self) -> Result<(), DataPlaneError> {
        self.worker
            .join()
            .map_err(|_| DataPlaneError::Thread("data-plane server thread panicked".to_owned()))
    }
}

fn validate_listeners(listeners: &[StaticListenerConfig]) -> Result<(), DataPlaneError> {
    let mut addresses = BTreeSet::new();
    for listener in listeners {
        if !matches!(
            listener.protocol,
            ListenerProtocol::Http | ListenerProtocol::Https
        ) {
            return Err(DataPlaneError::InvalidListener(format!(
                "listener `{}` uses unsupported raw TCP",
                listener.id
            )));
        }
        if !addresses.insert(listener.address.clone()) {
            return Err(DataPlaneError::InvalidListener(format!(
                "duplicate listener address `{}`",
                listener.address
            )));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::PingoraEngineConfig;

    #[test]
    fn engine_config_precedence_cli_over_yaml_over_default() {
        let defaults = PingoraEngineConfig::default().resolve().unwrap();
        assert_eq!(defaults.threads, 1);
        assert_eq!(defaults.upstream_keepalive_pool_size, 128);

        let temp = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(
            temp.path(),
            "---\nversion: 1\nthreads: 2\nupstream_keepalive_pool_size: 256\ngrace_period_seconds: 45\n",
        )
        .unwrap();

        let from_file = PingoraEngineConfig {
            conf_path: Some(temp.path().to_path_buf()),
            ..PingoraEngineConfig::default()
        }
        .resolve()
        .unwrap();
        assert_eq!(from_file.threads, 2);
        assert_eq!(from_file.upstream_keepalive_pool_size, 256);
        assert_eq!(from_file.grace_period_seconds, Some(45));

        let overridden = PingoraEngineConfig {
            conf_path: Some(temp.path().to_path_buf()),
            threads: Some(4),
            upstream_keepalive_pool_size: Some(512),
            grace_period_seconds: Some(15),
        }
        .resolve()
        .unwrap();
        assert_eq!(overridden.threads, 4);
        assert_eq!(overridden.upstream_keepalive_pool_size, 512);
        assert_eq!(overridden.grace_period_seconds, Some(15));
    }

    #[test]
    fn engine_config_rejects_zero_threads_and_missing_file() {
        assert!(
            PingoraEngineConfig {
                threads: Some(0),
                ..PingoraEngineConfig::default()
            }
            .resolve()
            .is_err()
        );
        assert!(
            PingoraEngineConfig {
                conf_path: Some("/nonexistent/pingora.yaml".into()),
                ..PingoraEngineConfig::default()
            }
            .resolve()
            .is_err()
        );
    }
}
