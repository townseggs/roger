//! Docker and Swarm backed configuration discovery.
//!
//! Standalone containers are discovered from Docker engine inspect data and
//! kept current using the container event stream. Swarm services are polled
//! from a manager and may expose either service VIPs or individual running
//! task addresses.

mod conversion;

use std::{
    collections::HashMap,
    net::IpAddr,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use async_trait::async_trait;
use bollard::{
    Docker,
    query_parameters::{
        EventsOptionsBuilder, ListContainersOptions, ListNetworksOptions, ListServicesOptions,
        ListTasksOptions,
    },
};
use futures_util::StreamExt;
use roger_ir::{ConfigProvider, PartialIR, ProviderUpdate};
use thiserror::Error;
use tokio::{
    sync::{mpsc, watch},
    time::{Instant, MissedTickBehavior},
};
use tracing::{debug, warn};

use crate::conversion::{
    DiscoveredWorkload, StandaloneContainer, SwarmSnapshot, build_partial, parse_workload_groups,
    standalone_endpoint, swarm_endpoints,
};

const DEFAULT_HTTP_LISTEN: &str = "0.0.0.0:80";
const DEFAULT_HTTPS_LISTEN: &str = "0.0.0.0:443";

/// Docker discovery mode.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum DockerMode {
    /// Inspect local containers and follow Docker engine events.
    #[default]
    Standalone,
    /// Poll services and tasks through a Swarm manager.
    Swarm,
}

/// How Swarm service endpoints are selected.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum SwarmEndpointMode {
    /// Use the service's virtual IP.
    Vip,
    /// Use addresses assigned to running tasks.
    #[default]
    Task,
}

/// Configuration for [`DockerProvider`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DockerProviderConfig {
    /// Provider identity emitted in partial IR.
    pub provider_id: String,
    /// Standalone or Swarm discovery.
    pub mode: DockerMode,
    /// Swarm endpoint selection mode.
    pub swarm_endpoint_mode: SwarmEndpointMode,
    /// Preferred Docker network. `roger.network` sets a container default and
    /// `roger.<name>.network` overrides it for one workload group.
    pub network: Option<String>,
    /// Prefer a published host-port binding over the container/task IP.
    pub use_bind_port_ip: bool,
    /// Address substituted for an unspecified (`0.0.0.0`/`::`) address and
    /// used for host-network workloads.
    pub fallback_node_ip: Option<IpAddr>,
    /// Listen address used by the shared `web` listener.
    pub http_listen: String,
    /// Listen address used by the shared `websecure` listener.
    pub https_listen: String,
    /// Standalone daemon reconciliation and Swarm polling interval.
    pub reconcile_interval: Duration,
    /// First reconnect delay after the Docker event stream disconnects.
    pub reconnect_initial_delay: Duration,
    /// Maximum reconnect delay.
    pub reconnect_max_delay: Duration,
}

impl Default for DockerProviderConfig {
    fn default() -> Self {
        Self {
            provider_id: "docker".to_owned(),
            mode: DockerMode::Standalone,
            swarm_endpoint_mode: SwarmEndpointMode::Task,
            network: None,
            use_bind_port_ip: false,
            fallback_node_ip: None,
            http_listen: DEFAULT_HTTP_LISTEN.to_owned(),
            https_listen: DEFAULT_HTTPS_LISTEN.to_owned(),
            reconcile_interval: Duration::from_secs(60),
            reconnect_initial_delay: Duration::from_secs(1),
            reconnect_max_delay: Duration::from_secs(30),
        }
    }
}

/// Errors returned by the Docker provider.
#[derive(Debug, Error)]
pub enum DockerError {
    /// The Docker API request failed.
    #[error("docker API error: {0}")]
    Docker(#[from] bollard::errors::Error),
    /// The provider configuration is invalid.
    #[error("invalid Docker provider configuration: {0}")]
    InvalidConfiguration(String),
}

/// Docker configuration provider.
#[derive(Clone)]
pub struct DockerProvider {
    config: DockerProviderConfig,
    docker: Docker,
}

impl std::fmt::Debug for DockerProvider {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("DockerProvider")
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}

impl DockerProvider {
    /// Connects to Docker using the same environment/context discovery as the
    /// Docker CLI.
    pub fn new(config: DockerProviderConfig) -> Result<Self, DockerError> {
        let docker = Docker::connect_with_defaults()?;
        Self::with_docker(config, docker)
    }

    /// Creates a provider around an existing Docker client.
    pub fn with_docker(config: DockerProviderConfig, docker: Docker) -> Result<Self, DockerError> {
        validate_config(&config)?;
        Ok(Self { config, docker })
    }

    /// Returns the provider configuration.
    pub fn config(&self) -> &DockerProviderConfig {
        &self.config
    }

    async fn load_standalone(&self) -> Result<PartialIR, DockerError> {
        let containers = self
            .docker
            .list_containers(Some(ListContainersOptions {
                all: true,
                ..ListContainersOptions::default()
            }))
            .await?;
        let mut workloads = Vec::new();

        for summary in containers {
            let Some(id) = summary.id else {
                continue;
            };
            let inspected = match self.docker.inspect_container(&id, None).await {
                Ok(inspected) => inspected,
                Err(error) => {
                    warn!(container = %id, %error, "failed to inspect Docker container");
                    continue;
                }
            };
            let Some(container) = StandaloneContainer::from_inspect(inspected, &id) else {
                continue;
            };
            for group in parse_workload_groups(&container.labels) {
                let Some(address) = standalone_endpoint(&container, &self.config, &group) else {
                    continue;
                };
                let weight = group.weight;
                workloads.push(DiscoveredWorkload {
                    container_name: container.name.clone(),
                    group,
                    endpoints: vec![roger_ir::Endpoint { address, weight }],
                });
            }
        }

        Ok(build_partial(
            &self.config,
            workloads,
            snapshot_version("standalone"),
        ))
    }

    async fn load_swarm(&self) -> Result<PartialIR, DockerError> {
        let services = self
            .docker
            .list_services(None::<ListServicesOptions>)
            .await?;
        let tasks = self.docker.list_tasks(None::<ListTasksOptions>).await?;
        let networks = self
            .docker
            .list_networks(None::<ListNetworksOptions>)
            .await?;
        let mut snapshot = SwarmSnapshot::from_models(services, tasks, networks);

        let node_ids = snapshot.node_ids_requiring_inspection(&self.config);
        for node_id in node_ids {
            match self.docker.inspect_node(&node_id).await {
                Ok(node) => {
                    if let Some(address) = node.status.and_then(|status| status.addr) {
                        snapshot.node_ips.insert(node_id, address);
                    }
                }
                Err(error) => {
                    warn!(node = %node_id, %error, "failed to inspect Swarm node");
                }
            }
        }

        let mut workloads = Vec::new();
        for service in &snapshot.services {
            for group in parse_workload_groups(&service.labels) {
                let endpoints = swarm_endpoints(&snapshot, service, &group, &self.config);
                if !endpoints.is_empty() {
                    workloads.push(DiscoveredWorkload {
                        container_name: service.name.clone(),
                        group,
                        endpoints,
                    });
                }
            }
        }

        Ok(build_partial(
            &self.config,
            workloads,
            snapshot_version("swarm"),
        ))
    }

    async fn send_current(&self, tx: &mpsc::Sender<ProviderUpdate>) -> Result<bool, DockerError> {
        let update = ProviderUpdate::new(match self.config.mode {
            DockerMode::Standalone => self.load_standalone().await?,
            DockerMode::Swarm => self.load_swarm().await?,
        });
        Ok(tx.send(update).await.is_ok())
    }

    async fn publish_current(&self, tx: &mpsc::Sender<ProviderUpdate>) -> bool {
        match self.send_current(tx).await {
            Ok(receiver_open) => receiver_open,
            Err(error) => {
                warn!(%error, "Docker configuration refresh failed");
                true
            }
        }
    }

    async fn watch_standalone(
        &self,
        tx: mpsc::Sender<ProviderUpdate>,
        mut shutdown: watch::Receiver<bool>,
    ) -> Result<(), DockerError> {
        if *shutdown.borrow() || !self.publish_current(&tx).await {
            return Ok(());
        }

        let mut reconnect_delay = self.config.reconnect_initial_delay;
        let mut reconcile = tokio::time::interval_at(
            Instant::now() + self.config.reconcile_interval,
            self.config.reconcile_interval,
        );
        reconcile.set_missed_tick_behavior(MissedTickBehavior::Skip);
        loop {
            if *shutdown.borrow() {
                return Ok(());
            }
            let options = EventsOptionsBuilder::new()
                .filters(&event_filters())
                .build();
            let mut events = Box::pin(self.docker.events(Some(options)));

            loop {
                tokio::select! {
                    _ = shutdown.changed() => return Ok(()),
                    _ = reconcile.tick() => {
                        if !self.publish_current(&tx).await {
                            return Ok(());
                        }
                    }
                    event = events.next() => {
                        match event {
                            Some(Ok(event)) if is_relevant_event(event.action.as_deref()) => {
                                debug!(action = ?event.action, "Docker container event changed routing state");
                                if !self.publish_current(&tx).await {
                                    return Ok(());
                                }
                                reconnect_delay = self.config.reconnect_initial_delay;
                            }
                            Some(Ok(_)) => {
                                reconnect_delay = self.config.reconnect_initial_delay;
                            }
                            Some(Err(error)) => {
                                warn!(%error, "Docker event stream failed");
                                break;
                            }
                            None => break,
                        }
                    }
                }
            }

            debug!(?reconnect_delay, "reconnecting Docker event stream");
            tokio::select! {
                _ = shutdown.changed() => return Ok(()),
                _ = reconcile.tick() => {
                    if !self.publish_current(&tx).await {
                        return Ok(());
                    }
                }
                _ = tokio::time::sleep(reconnect_delay) => {}
            }
            reconnect_delay = next_backoff(reconnect_delay, self.config.reconnect_max_delay);
        }
    }

    async fn watch_swarm(
        &self,
        tx: mpsc::Sender<ProviderUpdate>,
        mut shutdown: watch::Receiver<bool>,
    ) -> Result<(), DockerError> {
        if *shutdown.borrow() || !self.publish_current(&tx).await {
            return Ok(());
        }

        let mut poll = tokio::time::interval_at(
            Instant::now() + self.config.reconcile_interval,
            self.config.reconcile_interval,
        );
        poll.set_missed_tick_behavior(MissedTickBehavior::Skip);
        loop {
            tokio::select! {
                _ = shutdown.changed() => return Ok(()),
                _ = poll.tick() => {
                    if !self.publish_current(&tx).await {
                        return Ok(());
                    }
                }
            }
        }
    }
}

#[async_trait]
impl ConfigProvider for DockerProvider {
    type Error = DockerError;

    fn id(&self) -> &str {
        &self.config.provider_id
    }

    async fn load(&self) -> Result<ProviderUpdate, Self::Error> {
        Ok(ProviderUpdate::new(match self.config.mode {
            DockerMode::Standalone => self.load_standalone().await?,
            DockerMode::Swarm => self.load_swarm().await?,
        }))
    }

    async fn watch(
        &self,
        tx: mpsc::Sender<ProviderUpdate>,
        shutdown: watch::Receiver<bool>,
    ) -> Result<(), Self::Error> {
        match self.config.mode {
            DockerMode::Standalone => self.watch_standalone(tx, shutdown).await,
            DockerMode::Swarm => self.watch_swarm(tx, shutdown).await,
        }
    }
}

fn validate_config(config: &DockerProviderConfig) -> Result<(), DockerError> {
    if config.provider_id.trim().is_empty() {
        return Err(DockerError::InvalidConfiguration(
            "provider_id must not be empty".to_owned(),
        ));
    }
    if config.reconcile_interval.is_zero() {
        return Err(DockerError::InvalidConfiguration(
            "reconcile_interval must be greater than zero".to_owned(),
        ));
    }
    if config.reconnect_initial_delay.is_zero() || config.reconnect_max_delay.is_zero() {
        return Err(DockerError::InvalidConfiguration(
            "reconnect delays must be greater than zero".to_owned(),
        ));
    }
    if config.reconnect_initial_delay > config.reconnect_max_delay {
        return Err(DockerError::InvalidConfiguration(
            "reconnect_initial_delay must not exceed reconnect_max_delay".to_owned(),
        ));
    }
    Ok(())
}

fn snapshot_version(prefix: &str) -> String {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    format!("{prefix}-{nanos}")
}

fn event_filters() -> HashMap<&'static str, Vec<&'static str>> {
    HashMap::from([
        ("type", vec!["container"]),
        (
            "event",
            vec![
                "start",
                "die",
                "health_status",
                "health_status: starting",
                "health_status: healthy",
                "health_status: unhealthy",
            ],
        ),
    ])
}

fn is_relevant_event(action: Option<&str>) -> bool {
    matches!(action, Some("start" | "die"))
        || action.is_some_and(|action| action.starts_with("health_status"))
}

fn next_backoff(current: Duration, maximum: Duration) -> Duration {
    current.saturating_mul(2).min(maximum)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recognizes_relevant_container_events() {
        assert!(is_relevant_event(Some("start")));
        assert!(is_relevant_event(Some("die")));
        assert!(is_relevant_event(Some("health_status: healthy")));
        assert!(!is_relevant_event(Some("exec_start")));
        assert!(!is_relevant_event(None));
    }

    #[test]
    fn reconnect_backoff_is_capped() {
        assert_eq!(
            next_backoff(Duration::from_secs(4), Duration::from_secs(10)),
            Duration::from_secs(8)
        );
        assert_eq!(
            next_backoff(Duration::from_secs(8), Duration::from_secs(10)),
            Duration::from_secs(10)
        );
    }
}
