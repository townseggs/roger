//! Public data-plane startup facade used by `roger-cli`.

use std::{
    collections::BTreeSet,
    sync::mpsc as std_mpsc,
    thread::{self, JoinHandle},
    time::Duration,
};

use pingora::{
    lb::{HealthCheckService, health_check::TcpHealthCheck},
    listeners::tls::TlsSettings,
    proxy::http_proxy_service_with_name,
    server::Server,
    services::background::background_service,
};
use roger_ir::{CompiledIR, ListenerProtocol};

use crate::{
    ConfigSyncConfig, ConfigSyncer, DataPlaneError, DynamicProxy, DynamicTls, ProxyRuntime,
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

/// Runtime options for starting the Pingora data plane.
#[derive(Debug, Clone)]
pub struct DataPlaneConfig {
    /// Control-plane synchronization settings.
    pub sync: ConfigSyncConfig,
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
        let may_start_without_listener = !self.config.static_listeners.is_empty();
        syncer
            .bootstrap_with_listener_requirement(!may_start_without_listener)
            .await?;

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
        if listeners.is_empty() {
            return Err(DataPlaneError::NoInitialConfiguration(
                "snapshot contains no HTTP or HTTPS listeners and no static listeners are configured"
                    .to_owned(),
            ));
        }
        validate_listeners(&listeners)?;

        Ok(PreparedDataPlane {
            runtime: self.runtime,
            config: self.config,
            syncer,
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
    syncer: ConfigSyncer,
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
        let mut server = Server::new(None)?;
        server.bootstrap();

        let mut proxy_service = http_proxy_service_with_name(
            &server.configuration,
            DynamicProxy::new(self.runtime.clone()),
            &self.config.service_name,
        );
        for listener in &self.listeners {
            match listener.protocol {
                ListenerProtocol::Http => proxy_service.add_tcp(&listener.address),
                ListenerProtocol::Https => {
                    let tls = DynamicTls::new(&listener.id, self.runtime.state_handle());
                    let mut settings = TlsSettings::with_callbacks(Box::new(tls))?;
                    settings.enable_h2();
                    proxy_service.add_tls_with_settings(&listener.address, None, settings);
                }
                ListenerProtocol::Tcp | ListenerProtocol::TcpTls => {
                    return Err(DataPlaneError::InvalidListener(format!(
                        "listener `{}` uses unsupported raw TCP",
                        listener.id
                    )));
                }
            }
        }
        server.add_service(proxy_service);

        let health_registry = self.runtime.health_registry();
        health_registry.set_health_check(TcpHealthCheck::new());
        let mut health = HealthCheckService::new(health_registry);
        health.health_check_frequency = Some(self.config.health_check_frequency);
        server.add_service(background_service("roger-health-check", health));
        server.add_service(background_service("roger-config-sync", self.syncer.clone()));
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
