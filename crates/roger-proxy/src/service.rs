//! Public data-plane startup facade used by `roger-cli`.

use std::time::Duration;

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

/// Runtime options for starting the Pingora data plane.
#[derive(Debug, Clone)]
pub struct DataPlaneConfig {
    /// Control-plane synchronization settings.
    pub sync: ConfigSyncConfig,
    /// An optional embedded initial configuration. Normal deployments rely on
    /// the local cache or control-plane bootstrap instead.
    pub initial_ir: Option<CompiledIR>,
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
            service_name: "roger-dataplane".to_owned(),
            health_check_frequency: Duration::from_secs(2),
        }
    }
}

/// A prepared data plane.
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

    /// Loads the initial generation, binds configured listeners, starts
    /// background services, and runs Pingora until process termination.
    pub async fn run(self) -> Result<(), DataPlaneError> {
        if let Some(ir) = self.config.initial_ir.clone() {
            let hash = roger_proto::compute_hash(&ir);
            self.runtime.apply_ir(ir, hash).await?;
        }

        let syncer = ConfigSyncer::new(self.runtime.clone(), self.config.sync.clone());
        syncer.bootstrap().await?;
        if !self.runtime.snapshot().has_listeners() {
            return Err(DataPlaneError::NoInitialConfiguration(
                "snapshot contains no HTTP or HTTPS listeners".to_owned(),
            ));
        }

        let mut server = Server::new(None)?;
        server.bootstrap();

        let mut proxy_service = http_proxy_service_with_name(
            &server.configuration,
            DynamicProxy::new(self.runtime.clone()),
            &self.config.service_name,
        );
        for listener in self.runtime.snapshot().listeners() {
            match listener.protocol() {
                ListenerProtocol::Http => proxy_service.add_tcp(listener.address()),
                ListenerProtocol::Https => {
                    let tls = DynamicTls::new(listener.id(), self.runtime.state_handle());
                    let mut settings = TlsSettings::with_callbacks(Box::new(tls))?;
                    settings.enable_h2();
                    proxy_service.add_tls_with_settings(listener.address(), None, settings);
                }
                ListenerProtocol::Tcp | ListenerProtocol::TcpTls => {
                    unreachable!("unsupported listeners are rejected during snapshot compilation")
                }
            }
        }
        server.add_service(proxy_service);

        let health_registry = self.runtime.health_registry();
        health_registry.set_health_check(TcpHealthCheck::new());
        let mut health = HealthCheckService::new(health_registry);
        health.health_check_frequency = Some(self.config.health_check_frequency);
        server.add_service(background_service("roger-health-check", health));
        server.add_service(background_service("roger-config-sync", syncer));

        server.run_forever()
    }
}
