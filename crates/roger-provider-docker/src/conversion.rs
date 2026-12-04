use std::collections::{BTreeMap, BTreeSet, HashMap};

use bollard::models::{
    ContainerInspectResponse, Network as DockerNetwork, Service, Task, TaskState,
};
use roger_ir::{
    Cluster, ClusterProtocol, Endpoint, Listener, ListenerProtocol, LoadBalancingPolicy, MatchAST,
    Metadata, PartialIR, Route, RouteAction,
};
use tracing::warn;

use crate::{DockerProviderConfig, SwarmEndpointMode};

#[derive(Debug, Clone, Default)]
pub(crate) struct PortBinding {
    pub host_ip: String,
    pub host_port: u16,
}

#[derive(Debug, Clone, Default)]
pub(crate) struct StandaloneContainer {
    pub name: String,
    pub labels: BTreeMap<String, String>,
    pub running: bool,
    pub health: Option<String>,
    pub network_mode: Option<String>,
    pub networks: BTreeMap<String, String>,
    pub ports: BTreeMap<u16, Vec<PortBinding>>,
}

impl StandaloneContainer {
    pub(crate) fn from_inspect(
        inspected: ContainerInspectResponse,
        fallback_id: &str,
    ) -> Option<Self> {
        let ContainerInspectResponse {
            name,
            state,
            config,
            host_config,
            network_settings,
            ..
        } = inspected;
        let state = state?;
        let labels = config
            .and_then(|config| config.labels)
            .unwrap_or_default()
            .into_iter()
            .collect();
        let network_settings = network_settings.unwrap_or_default();
        let mut networks = BTreeMap::new();
        for (name, endpoint) in network_settings.networks.unwrap_or_default() {
            if let Some(address) = endpoint.ip_address.filter(|address| !address.is_empty()) {
                networks.insert(name, address);
            }
        }
        let mut ports = BTreeMap::new();
        for (port, bindings) in network_settings.ports.unwrap_or_default() {
            let Some(port) = port.split('/').next().and_then(|port| port.parse().ok()) else {
                continue;
            };
            let bindings = bindings
                .unwrap_or_default()
                .into_iter()
                .filter_map(|binding| {
                    let host_port = binding.host_port?.parse().ok()?;
                    Some(PortBinding {
                        host_ip: binding.host_ip.unwrap_or_default(),
                        host_port,
                    })
                })
                .collect::<Vec<_>>();
            ports.insert(port, bindings);
        }

        let name = name
            .map(|name| name.trim_start_matches('/').to_owned())
            .filter(|name| !name.is_empty())
            .unwrap_or_else(|| fallback_id.to_owned());

        Some(Self {
            name,
            labels,
            running: state.running.unwrap_or(false)
                && state
                    .status
                    .is_none_or(|status| status.to_string() == "running"),
            health: state
                .health
                .and_then(|health| health.status)
                .map(|status| status.to_string()),
            network_mode: host_config.and_then(|config| config.network_mode),
            networks,
            ports,
        })
    }

    pub(crate) fn healthy(&self) -> bool {
        self.running
            && self
                .health
                .as_deref()
                .is_none_or(|health| matches!(health, "" | "none" | "healthy"))
    }
}

#[derive(Debug, Clone)]
pub(crate) struct SwarmService {
    pub id: String,
    pub name: String,
    pub labels: BTreeMap<String, String>,
    pub virtual_ips: Vec<(Option<String>, String)>,
}

#[derive(Debug, Clone)]
pub(crate) struct SwarmTask {
    pub service_id: String,
    pub node_id: Option<String>,
    pub running: bool,
    pub attachments: Vec<SwarmAttachment>,
}

#[derive(Debug, Clone)]
pub(crate) struct SwarmAttachment {
    pub network_id: Option<String>,
    pub network_name: Option<String>,
    pub addresses: Vec<String>,
}

#[derive(Debug, Clone, Default)]
pub(crate) struct SwarmSnapshot {
    pub services: Vec<SwarmService>,
    pub tasks: Vec<SwarmTask>,
    pub network_names: BTreeMap<String, String>,
    pub node_ips: BTreeMap<String, String>,
}

impl SwarmSnapshot {
    pub(crate) fn from_models(
        services: Vec<Service>,
        tasks: Vec<Task>,
        networks: Vec<DockerNetwork>,
    ) -> Self {
        let network_names = networks
            .into_iter()
            .filter_map(|network| Some((network.id?, network.name?)))
            .collect();
        let services = services
            .into_iter()
            .filter_map(|service| {
                let spec = service.spec?;
                let id = service.id?;
                let name = spec
                    .name
                    .filter(|name| !name.is_empty())
                    .unwrap_or_else(|| id.clone());
                let virtual_ips = service
                    .endpoint
                    .and_then(|endpoint| endpoint.virtual_ips)
                    .unwrap_or_default()
                    .into_iter()
                    .filter_map(|vip| Some((vip.network_id, vip.addr?)))
                    .collect();
                Some(SwarmService {
                    id,
                    name,
                    labels: spec.labels.unwrap_or_default().into_iter().collect(),
                    virtual_ips,
                })
            })
            .collect();
        let tasks = tasks
            .into_iter()
            .filter_map(|task| {
                let service_id = task.service_id?;
                let status = task.status?;
                let running = status.state == Some(TaskState::RUNNING)
                    && task.desired_state == Some(TaskState::RUNNING);
                let attachments = task
                    .networks_attachments
                    .unwrap_or_default()
                    .into_iter()
                    .map(|attachment| {
                        let network = attachment.network.unwrap_or_default();
                        SwarmAttachment {
                            network_id: network.id,
                            network_name: network.name,
                            addresses: attachment.addresses.unwrap_or_default(),
                        }
                    })
                    .collect();
                Some(SwarmTask {
                    service_id,
                    node_id: task.node_id,
                    running,
                    attachments,
                })
            })
            .collect();
        Self {
            services,
            tasks,
            network_names,
            node_ips: BTreeMap::new(),
        }
    }

    pub(crate) fn node_ids_requiring_inspection(
        &self,
        config: &DockerProviderConfig,
    ) -> BTreeSet<String> {
        if config.swarm_endpoint_mode != SwarmEndpointMode::Task {
            return BTreeSet::new();
        }
        let services = self
            .services
            .iter()
            .map(|service| (service.id.as_str(), service))
            .collect::<HashMap<_, _>>();
        self.tasks
            .iter()
            .filter(|task| task.running)
            .filter(|task| {
                services
                    .get(task.service_id.as_str())
                    .is_some_and(|service| {
                        selected_network(
                            &service.labels,
                            config,
                            task.attachments.iter().filter_map(|item| {
                                item.network_name.as_deref().or(item.network_id.as_deref())
                            }),
                        )
                        .as_deref()
                            == Some("host")
                    })
            })
            .filter_map(|task| task.node_id.clone())
            .collect()
    }
}

#[derive(Debug)]
pub(crate) struct DiscoveredWorkload {
    pub name: String,
    pub labels: BTreeMap<String, String>,
    pub endpoints: Vec<Endpoint>,
}

pub(crate) fn standalone_endpoint(
    container: &StandaloneContainer,
    config: &DockerProviderConfig,
    labels: &BTreeMap<String, String>,
) -> Option<String> {
    if !container.healthy() {
        return None;
    }
    let port = label_port(labels)?;
    let selected_network = selected_network(
        labels,
        config,
        container.networks.keys().map(String::as_str),
    );

    if config.use_bind_port_ip
        && let Some(binding) = container
            .ports
            .get(&port)
            .and_then(|bindings| bindings.iter().min_by_key(|binding| &binding.host_ip))
    {
        let host = normalize_host(&binding.host_ip, config)?;
        return Some(format_address(&host, binding.host_port));
    }

    if selected_network.as_deref() == Some("host")
        || container.network_mode.as_deref() == Some("host")
    {
        return Some(format_address(&fallback_host(config), port));
    }

    let address = match selected_network {
        Some(network) => container.networks.get(&network)?,
        None => container.networks.values().next()?,
    };
    Some(format_address(&normalize_host(address, config)?, port))
}

pub(crate) fn swarm_endpoints(
    snapshot: &SwarmSnapshot,
    service: &SwarmService,
    labels: &BTreeMap<String, String>,
    config: &DockerProviderConfig,
) -> Vec<Endpoint> {
    let Some(port) = label_port(labels) else {
        return Vec::new();
    };
    let Some(weight) = label_weight(labels) else {
        warn!(
            service = %service.name,
            value = ?labels.get("roger.weight"),
            "invalid roger.weight; ignoring Swarm service"
        );
        return Vec::new();
    };

    let selected = selected_network(
        labels,
        config,
        snapshot
            .tasks
            .iter()
            .filter(|task| task.service_id == service.id && task.running)
            .flat_map(|task| task.attachments.iter())
            .filter_map(|attachment| {
                attachment
                    .network_name
                    .as_deref()
                    .or(attachment.network_id.as_deref())
            }),
    );

    let mut addresses = BTreeSet::new();
    match config.swarm_endpoint_mode {
        SwarmEndpointMode::Vip => {
            if selected.as_deref() == Some("host") {
                return Vec::new();
            }
            let selected_id = selected
                .as_deref()
                .and_then(|network| network_id(snapshot, network));
            for (network_id, address) in &service.virtual_ips {
                if selected_id
                    .as_deref()
                    .is_none_or(|id| network_id.as_deref() == Some(id))
                    && let Some(address) = strip_cidr(address)
                {
                    addresses.insert(address.to_owned());
                }
            }
        }
        SwarmEndpointMode::Task => {
            for task in snapshot
                .tasks
                .iter()
                .filter(|task| task.service_id == service.id && task.running)
            {
                if selected.as_deref() == Some("host") {
                    if let Some(node_ip) = task
                        .node_id
                        .as_deref()
                        .and_then(|node_id| snapshot.node_ips.get(node_id))
                        .cloned()
                        .or_else(|| config.fallback_node_ip.map(|ip| ip.to_string()))
                    {
                        addresses.insert(node_ip);
                    }
                    continue;
                }
                for attachment in task.attachments.iter().filter(|attachment| {
                    attachment_matches(attachment, selected.as_deref(), snapshot)
                }) {
                    for address in &attachment.addresses {
                        if let Some(address) = strip_cidr(address)
                            .and_then(|address| normalize_host_optional(address, config))
                        {
                            addresses.insert(address);
                        }
                    }
                }
            }
        }
    }

    addresses
        .into_iter()
        .map(|address| Endpoint {
            address: format_address(&address, port),
            weight,
        })
        .collect()
}

pub(crate) fn build_partial(
    config: &DockerProviderConfig,
    workloads: Vec<DiscoveredWorkload>,
    version: String,
) -> PartialIR {
    let mut clusters = Vec::new();
    let mut listeners = BTreeMap::<String, Listener>::new();

    for workload in workloads {
        if !label_enabled(&workload.labels) || workload.endpoints.is_empty() {
            continue;
        }
        let (listener_id, listener_address, listener_protocol) =
            workload_listener(config, &workload.labels);
        if let Some(existing) = listeners.get(&listener_id) {
            if existing.address != listener_address || existing.protocol != listener_protocol {
                warn!(
                    workload = %workload.name,
                    listener_id = %listener_id,
                    existing_address = %existing.address,
                    existing_protocol = ?existing.protocol,
                    requested_address = %listener_address,
                    requested_protocol = ?listener_protocol,
                    "conflicting Docker listener declaration; skipping workload"
                );
                continue;
            }
        } else {
            listeners.insert(
                listener_id.clone(),
                empty_listener(
                    &listener_id,
                    &listener_address,
                    listener_protocol,
                    &config.provider_id,
                ),
            );
        }

        let filter_ids = workload
            .labels
            .get("roger.middlewares")
            .map(|value| {
                value
                    .split(',')
                    .map(str::trim)
                    .filter(|value| !value.is_empty())
                    .map(str::to_owned)
                    .collect()
            })
            .unwrap_or_default();
        let cluster_id = workload.name.clone();
        let metadata = workload_metadata(&config.provider_id, &workload);
        clusters.push(Cluster {
            id: cluster_id.clone(),
            endpoints: workload.endpoints,
            protocol: ClusterProtocol::Http1,
            load_balancing: LoadBalancingPolicy::RoundRobin,
            connect_timeout_ms: None,
            metadata: metadata.clone(),
        });
        let route = Route {
            id: workload.name.clone(),
            match_ast: route_match(&workload.labels),
            action: RouteAction::Forward {
                cluster_id,
                rewrite_path: None,
            },
            filter_ids,
            metadata,
        };
        if let Some(listener) = listeners.get_mut(&listener_id) {
            listener.routes.push(route);
        }
    }

    clusters.sort_by(|left, right| left.id.cmp(&right.id));

    PartialIR {
        source: config.provider_id.clone(),
        version,
        listeners: listeners.into_values().collect(),
        clusters,
        metadata: source_metadata(&config.provider_id, "docker"),
        ..PartialIR::default()
    }
}

fn workload_listener(
    config: &DockerProviderConfig,
    labels: &BTreeMap<String, String>,
) -> (String, String, ListenerProtocol) {
    let protocol = if label_tls(labels) {
        ListenerProtocol::Https
    } else {
        ListenerProtocol::Http
    };
    let configured_address = labels
        .get("roger.listen")
        .map(|address| address.trim())
        .filter(|address| !address.is_empty());
    let address = configured_address
        .map(str::to_owned)
        .unwrap_or_else(|| match protocol {
            ListenerProtocol::Https => config.https_listen.clone(),
            _ => config.http_listen.clone(),
        });
    let listener_id = labels
        .get("roger.listener")
        .map(|listener| listener.trim())
        .filter(|listener| !listener.is_empty())
        .map(str::to_owned)
        .unwrap_or_else(|| {
            if configured_address.is_some() {
                automatic_listener_id(protocol, &address)
            } else {
                default_listener_id(protocol).to_owned()
            }
        });
    (listener_id, address, protocol)
}

fn default_listener_id(protocol: ListenerProtocol) -> &'static str {
    if protocol == ListenerProtocol::Https {
        "websecure"
    } else {
        "web"
    }
}

fn automatic_listener_id(protocol: ListenerProtocol, address: &str) -> String {
    let scheme = if protocol == ListenerProtocol::Https {
        "https"
    } else {
        "http"
    };
    format!("{scheme}-{}", normalize_listener_address(address))
}

fn normalize_listener_address(address: &str) -> String {
    let mut normalized = String::new();
    for character in address.to_ascii_lowercase().chars() {
        match character {
            'a'..='z' | '0'..='9' | '.' => normalized.push(character),
            ':' => {
                push_id_separator(&mut normalized);
                normalized.push_str("v6");
                push_id_separator(&mut normalized);
            }
            '[' | ']' => {}
            _ => push_id_separator(&mut normalized),
        }
    }
    let normalized = normalized.trim_matches('-');
    if normalized.is_empty() {
        "address".to_owned()
    } else {
        normalized.to_owned()
    }
}

fn push_id_separator(value: &mut String) {
    if !value.is_empty() && !value.ends_with('-') {
        value.push('-');
    }
}

fn empty_listener(
    id: &str,
    address: &str,
    protocol: ListenerProtocol,
    provider_id: &str,
) -> Listener {
    Listener {
        id: id.to_owned(),
        address: address.to_owned(),
        protocol,
        tls_bundle_ids: Vec::new(),
        routes: Vec::new(),
        metadata: source_metadata(provider_id, id),
    }
}

fn workload_metadata(provider_id: &str, workload: &DiscoveredWorkload) -> Metadata {
    Metadata {
        name: workload.name.clone(),
        source: Some(provider_id.to_owned()),
        labels: workload.labels.clone(),
        ..Metadata::default()
    }
}

fn route_match(labels: &BTreeMap<String, String>) -> MatchAST {
    let hosts = labels
        .get("roger.host")
        .map(|hosts| {
            hosts
                .split(',')
                .map(str::trim)
                .filter(|host| !host.is_empty())
                .map(|value| MatchAST::Host {
                    value: value.to_owned(),
                })
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    let host_match = match hosts.len() {
        0 => None,
        1 => hosts.into_iter().next(),
        _ => Some(MatchAST::Or { expressions: hosts }),
    };
    let path_match = labels
        .get("roger.path_prefix")
        .map(|path| path.trim())
        .filter(|path| !path.is_empty())
        .map(|value| MatchAST::PathPrefix {
            value: value.to_owned(),
        });

    match (host_match, path_match) {
        (Some(host), Some(path)) => MatchAST::And {
            expressions: vec![host, path],
        },
        (Some(host), None) => host,
        (None, Some(path)) => path,
        (None, None) => MatchAST::Any,
    }
}

fn selected_network<'a>(
    labels: &BTreeMap<String, String>,
    config: &DockerProviderConfig,
    available: impl Iterator<Item = &'a str>,
) -> Option<String> {
    labels
        .get("roger.network")
        .filter(|network| !network.trim().is_empty())
        .or(config.network.as_ref())
        .cloned()
        .or_else(|| available.min().map(str::to_owned))
}

fn attachment_matches(
    attachment: &SwarmAttachment,
    selected: Option<&str>,
    snapshot: &SwarmSnapshot,
) -> bool {
    selected.is_none_or(|network| {
        attachment.network_name.as_deref() == Some(network)
            || attachment.network_id.as_deref() == Some(network)
            || attachment
                .network_id
                .as_deref()
                .and_then(|id| snapshot.network_names.get(id))
                .is_some_and(|name| name == network)
    })
}

fn network_id(snapshot: &SwarmSnapshot, network: &str) -> Option<String> {
    snapshot
        .network_names
        .iter()
        .find(|(id, name)| id.as_str() == network || name.as_str() == network)
        .map(|(id, _)| id.clone())
}

fn normalize_host(host: &str, config: &DockerProviderConfig) -> Option<String> {
    normalize_host_optional(host, config)
}

fn normalize_host_optional(host: &str, config: &DockerProviderConfig) -> Option<String> {
    let host = host.trim();
    if matches!(host, "" | "0.0.0.0" | "::" | "[::]") {
        return Some(fallback_host(config));
    }
    Some(host.trim_matches(['[', ']']).to_owned())
}

fn fallback_host(config: &DockerProviderConfig) -> String {
    config
        .fallback_node_ip
        .map(|address| address.to_string())
        .unwrap_or_else(|| "127.0.0.1".to_owned())
}

fn format_address(host: &str, port: u16) -> String {
    if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

fn strip_cidr(address: &str) -> Option<&str> {
    let address = address.split('/').next()?.trim();
    (!address.is_empty()).then_some(address)
}

fn label_enabled(labels: &BTreeMap<String, String>) -> bool {
    labels
        .get("roger.enable")
        .is_some_and(|value| truthy(value))
}

fn label_tls(labels: &BTreeMap<String, String>) -> bool {
    labels.get("roger.tls").is_some_and(|value| truthy(value))
        || labels
            .get("roger.scheme")
            .is_some_and(|scheme| scheme.eq_ignore_ascii_case("https"))
}

fn truthy(value: &str) -> bool {
    matches!(
        value.trim().to_ascii_lowercase().as_str(),
        "1" | "true" | "yes" | "on"
    )
}

fn label_port(labels: &BTreeMap<String, String>) -> Option<u16> {
    let default = if label_tls(labels) { 443 } else { 80 };
    let Some(value) = labels.get("roger.port") else {
        return Some(default);
    };
    match value.parse::<u16>() {
        Ok(port) if port > 0 => Some(port),
        _ => {
            warn!(value, "invalid roger.port; ignoring workload");
            None
        }
    }
}

pub(crate) fn label_weight(labels: &BTreeMap<String, String>) -> Option<u32> {
    match labels.get("roger.weight") {
        Some(value) => value.parse().ok().filter(|weight| *weight > 0),
        None => Some(1),
    }
}

fn source_metadata(provider_id: &str, name: &str) -> Metadata {
    Metadata {
        name: name.to_owned(),
        source: Some(provider_id.to_owned()),
        ..Metadata::default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bollard::models::{
        ContainerConfig, ContainerState, ContainerStateStatusEnum, EndpointSettings, Health,
        HealthStatusEnum, NetworkAttachment, NetworkSettings, ServiceEndpoint,
        ServiceEndpointVirtualIps, ServiceSpec, TaskStatus,
    };
    use std::net::Ipv4Addr;

    fn config() -> DockerProviderConfig {
        DockerProviderConfig {
            fallback_node_ip: Some(Ipv4Addr::new(192, 0, 2, 50).into()),
            ..DockerProviderConfig::default()
        }
    }

    fn labels(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
        pairs
            .iter()
            .map(|(key, value)| ((*key).to_owned(), (*value).to_owned()))
            .collect()
    }

    fn container() -> StandaloneContainer {
        StandaloneContainer {
            name: "api".to_owned(),
            labels: labels(&[
                ("roger.enable", "true"),
                ("roger.host", "api.example.com,www.example.com"),
                ("roger.path_prefix", "/v1"),
                ("roger.port", "8080"),
                ("roger.weight", "7"),
                ("roger.middlewares", "auth@file,ratelimit@file"),
            ]),
            running: true,
            health: Some("healthy".to_owned()),
            network_mode: None,
            networks: BTreeMap::from([
                ("front".to_owned(), "10.0.0.8".to_owned()),
                ("back".to_owned(), "10.1.0.8".to_owned()),
            ]),
            ports: BTreeMap::new(),
        }
    }

    fn workload(name: &str, pairs: &[(&str, &str)]) -> DiscoveredWorkload {
        DiscoveredWorkload {
            name: name.to_owned(),
            labels: labels(pairs),
            endpoints: vec![Endpoint {
                address: "10.0.0.8:8080".to_owned(),
                weight: 1,
            }],
        }
    }

    #[test]
    fn standalone_uses_selected_network_and_filters_health() {
        let mut container = container();
        let labels = labels(&[("roger.port", "8080"), ("roger.network", "back")]);
        assert_eq!(
            standalone_endpoint(&container, &config(), &labels).as_deref(),
            Some("10.1.0.8:8080")
        );
        container.health = Some("unhealthy".to_owned());
        assert_eq!(standalone_endpoint(&container, &config(), &labels), None);
        container.health = None;
        container.running = false;
        assert_eq!(standalone_endpoint(&container, &config(), &labels), None);
    }

    #[test]
    fn inspects_real_bollard_container_shape() {
        let inspected = ContainerInspectResponse {
            name: Some("/checkout".to_owned()),
            state: Some(ContainerState {
                status: Some(ContainerStateStatusEnum::RUNNING),
                running: Some(true),
                health: Some(Health {
                    status: Some(HealthStatusEnum::HEALTHY),
                    ..Health::default()
                }),
                ..ContainerState::default()
            }),
            config: Some(ContainerConfig {
                labels: Some(
                    labels(&[
                        ("roger.enable", "true"),
                        ("roger.port", "8080"),
                        ("roger.network", "app"),
                    ])
                    .into_iter()
                    .collect(),
                ),
                ..ContainerConfig::default()
            }),
            network_settings: Some(NetworkSettings {
                networks: Some(HashMap::from([
                    (
                        "app".to_owned(),
                        EndpointSettings {
                            ip_address: Some("172.20.0.5".to_owned()),
                            ..EndpointSettings::default()
                        },
                    ),
                    (
                        "other".to_owned(),
                        EndpointSettings {
                            ip_address: Some("172.21.0.5".to_owned()),
                            ..EndpointSettings::default()
                        },
                    ),
                ])),
                ..NetworkSettings::default()
            }),
            ..ContainerInspectResponse::default()
        };
        let container = StandaloneContainer::from_inspect(inspected, "fallback").unwrap();
        assert_eq!(container.name, "checkout");
        assert_eq!(container.health.as_deref(), Some("healthy"));
        assert_eq!(
            standalone_endpoint(&container, &config(), &container.labels).as_deref(),
            Some("172.20.0.5:8080")
        );
    }

    #[test]
    fn standalone_falls_back_from_unspecified_bind_address() {
        let mut container = container();
        container.ports.insert(
            8080,
            vec![PortBinding {
                host_ip: "0.0.0.0".to_owned(),
                host_port: 18080,
            }],
        );
        let labels = labels(&[("roger.port", "8080")]);
        let config = DockerProviderConfig {
            use_bind_port_ip: true,
            ..config()
        };
        assert_eq!(
            standalone_endpoint(&container, &config, &labels).as_deref(),
            Some("192.0.2.50:18080")
        );
    }

    #[test]
    fn host_network_uses_node_fallback() {
        let mut container = container();
        container.network_mode = Some("host".to_owned());
        let labels = labels(&[("roger.port", "9000")]);
        assert_eq!(
            standalone_endpoint(&container, &config(), &labels).as_deref(),
            Some("192.0.2.50:9000")
        );
    }

    #[test]
    fn swarm_task_mode_collects_only_running_task_addresses() {
        let snapshot = SwarmSnapshot {
            services: vec![],
            tasks: vec![
                SwarmTask {
                    service_id: "svc".to_owned(),
                    node_id: Some("node-1".to_owned()),
                    running: true,
                    attachments: vec![SwarmAttachment {
                        network_id: Some("net-id".to_owned()),
                        network_name: Some("overlay".to_owned()),
                        addresses: vec!["10.2.0.10/24".to_owned()],
                    }],
                },
                SwarmTask {
                    service_id: "svc".to_owned(),
                    node_id: Some("node-2".to_owned()),
                    running: false,
                    attachments: vec![SwarmAttachment {
                        network_id: Some("net-id".to_owned()),
                        network_name: Some("overlay".to_owned()),
                        addresses: vec!["10.2.0.11/24".to_owned()],
                    }],
                },
            ],
            network_names: BTreeMap::from([("net-id".to_owned(), "overlay".to_owned())]),
            node_ips: BTreeMap::new(),
        };
        let service = SwarmService {
            id: "svc".to_owned(),
            name: "api".to_owned(),
            labels: BTreeMap::new(),
            virtual_ips: Vec::new(),
        };
        assert_eq!(
            swarm_endpoints(
                &snapshot,
                &service,
                &labels(&[("roger.port", "8080")]),
                &config()
            ),
            vec![Endpoint {
                address: "10.2.0.10:8080".to_owned(),
                weight: 1,
            }]
        );
    }

    #[test]
    fn converts_real_bollard_swarm_models() {
        let services = vec![Service {
            id: Some("service-id".to_owned()),
            spec: Some(ServiceSpec {
                name: Some("public-api".to_owned()),
                labels: Some(
                    labels(&[("roger.enable", "true"), ("roger.port", "8080")])
                        .into_iter()
                        .collect(),
                ),
                ..ServiceSpec::default()
            }),
            endpoint: Some(ServiceEndpoint {
                virtual_ips: Some(vec![ServiceEndpointVirtualIps {
                    network_id: Some("network-id".to_owned()),
                    addr: Some("10.10.0.2/24".to_owned()),
                }]),
                ..ServiceEndpoint::default()
            }),
            ..Service::default()
        }];
        let tasks = vec![Task {
            service_id: Some("service-id".to_owned()),
            node_id: Some("node-id".to_owned()),
            status: Some(TaskStatus {
                state: Some(TaskState::RUNNING),
                ..TaskStatus::default()
            }),
            desired_state: Some(TaskState::RUNNING),
            networks_attachments: Some(vec![NetworkAttachment {
                network: Some(DockerNetwork {
                    id: Some("network-id".to_owned()),
                    name: Some("overlay".to_owned()),
                    ..DockerNetwork::default()
                }),
                addresses: Some(vec!["10.10.0.3/24".to_owned()]),
            }]),
            ..Task::default()
        }];
        let networks = vec![DockerNetwork {
            id: Some("network-id".to_owned()),
            name: Some("overlay".to_owned()),
            ..DockerNetwork::default()
        }];
        let snapshot = SwarmSnapshot::from_models(services, tasks, networks);
        let service = &snapshot.services[0];
        assert_eq!(service.name, "public-api");
        assert_eq!(
            swarm_endpoints(
                &snapshot,
                service,
                &service.labels,
                &DockerProviderConfig {
                    mode: crate::DockerMode::Swarm,
                    ..config()
                }
            )[0]
            .address,
            "10.10.0.3:8080"
        );
        assert_eq!(
            swarm_endpoints(
                &snapshot,
                service,
                &service.labels,
                &DockerProviderConfig {
                    mode: crate::DockerMode::Swarm,
                    swarm_endpoint_mode: SwarmEndpointMode::Vip,
                    ..config()
                }
            )[0]
            .address,
            "10.10.0.2:8080"
        );
    }

    #[test]
    fn swarm_vip_mode_uses_service_virtual_ip() {
        let snapshot = SwarmSnapshot {
            network_names: BTreeMap::from([("net-id".to_owned(), "overlay".to_owned())]),
            ..SwarmSnapshot::default()
        };
        let service = SwarmService {
            id: "svc".to_owned(),
            name: "api".to_owned(),
            labels: BTreeMap::new(),
            virtual_ips: vec![(Some("net-id".to_owned()), "10.2.0.2".to_owned())],
        };
        let config = DockerProviderConfig {
            swarm_endpoint_mode: SwarmEndpointMode::Vip,
            network: Some("overlay".to_owned()),
            ..config()
        };
        assert_eq!(
            swarm_endpoints(
                &snapshot,
                &service,
                &labels(&[("roger.port", "8081")]),
                &config
            )[0]
            .address,
            "10.2.0.2:8081"
        );
    }

    #[test]
    fn swarm_host_mode_uses_inspected_node_ip() {
        let snapshot = SwarmSnapshot {
            services: vec![],
            tasks: vec![SwarmTask {
                service_id: "svc".to_owned(),
                node_id: Some("node-1".to_owned()),
                running: true,
                attachments: vec![],
            }],
            network_names: BTreeMap::new(),
            node_ips: BTreeMap::from([("node-1".to_owned(), "203.0.113.10".to_owned())]),
        };
        let service = SwarmService {
            id: "svc".to_owned(),
            name: "api".to_owned(),
            labels: BTreeMap::new(),
            virtual_ips: Vec::new(),
        };
        let labels = labels(&[("roger.port", "8080"), ("roger.network", "host")]);
        assert_eq!(
            swarm_endpoints(&snapshot, &service, &labels, &config())[0].address,
            "203.0.113.10:8080"
        );
    }

    #[test]
    fn labels_translate_to_routes_listeners_and_clusters() {
        let container = container();
        let partial = build_partial(
            &config(),
            vec![DiscoveredWorkload {
                name: container.name,
                labels: container.labels,
                endpoints: vec![Endpoint {
                    address: "10.0.0.8:8080".to_owned(),
                    weight: 7,
                }],
            }],
            "v1".to_owned(),
        );
        assert_eq!(partial.listeners.len(), 1);
        assert_eq!(partial.listeners[0].id, "web");
        assert_eq!(partial.listeners[0].routes[0].id, "api");
        assert_eq!(
            partial.listeners[0].routes[0].filter_ids,
            vec!["auth@file", "ratelimit@file"]
        );
        assert_eq!(partial.clusters[0].endpoints[0].weight, 7);
        let MatchAST::And { expressions } = &partial.listeners[0].routes[0].match_ast else {
            panic!("host plus path should produce an AND expression");
        };
        assert!(matches!(
            &expressions[0],
            MatchAST::Or { expressions } if expressions.len() == 2
        ));
        assert_eq!(
            expressions[1],
            MatchAST::PathPrefix {
                value: "/v1".to_owned()
            }
        );
    }

    #[test]
    fn tls_labels_share_websecure_listener() {
        let partial = build_partial(
            &config(),
            vec![DiscoveredWorkload {
                name: "api".to_owned(),
                labels: labels(&[
                    ("roger.enable", "true"),
                    ("roger.host", "api.example.com"),
                    ("roger.tls", "true"),
                    ("roger.port", "8443"),
                    ("roger.scheme", "https"),
                ]),
                endpoints: vec![Endpoint {
                    address: "10.0.0.8:8443".to_owned(),
                    weight: 1,
                }],
            }],
            "v1".to_owned(),
        );
        assert_eq!(partial.listeners[0].id, "websecure");
        assert_eq!(partial.listeners[0].protocol, ListenerProtocol::Https);
    }

    #[test]
    fn tls_defaults_to_port_443_and_disabled_workloads_are_ignored() {
        let mut container = container();
        container.labels = labels(&[("roger.enable", "true"), ("roger.tls", "true")]);
        assert_eq!(
            standalone_endpoint(&container, &config(), &container.labels).as_deref(),
            Some("10.1.0.8:443")
        );

        let partial = build_partial(
            &config(),
            vec![DiscoveredWorkload {
                name: "disabled".to_owned(),
                labels: labels(&[("roger.enable", "false"), ("roger.port", "8080")]),
                endpoints: vec![Endpoint {
                    address: "10.0.0.9:8080".to_owned(),
                    weight: 1,
                }],
            }],
            "v1".to_owned(),
        );
        assert!(partial.listeners.is_empty());
        assert!(partial.clusters.is_empty());
    }

    #[test]
    fn custom_listen_without_listener_generates_a_stable_id() {
        let partial = build_partial(
            &config(),
            vec![workload(
                "fnos",
                &[("roger.enable", "true"), ("roger.listen", "[::]:10180")],
            )],
            "v1".to_owned(),
        );
        assert_eq!(partial.listeners.len(), 1);
        assert_eq!(partial.listeners[0].address, "[::]:10180");
        assert_eq!(partial.listeners[0].protocol, ListenerProtocol::Http);
        assert_ne!(partial.listeners[0].id, "web");
        assert_eq!(
            partial.listeners[0].id,
            automatic_listener_id(ListenerProtocol::Http, "[::]:10180")
        );
    }

    #[test]
    fn different_custom_listen_addresses_create_independent_listeners() {
        let partial = build_partial(
            &config(),
            vec![
                workload(
                    "api-a",
                    &[("roger.enable", "true"), ("roger.listen", "[::]:10180")],
                ),
                workload(
                    "api-b",
                    &[("roger.enable", "true"), ("roger.listen", "[::]:10181")],
                ),
            ],
            "v1".to_owned(),
        );
        assert_eq!(partial.listeners.len(), 2);
        let addresses = partial
            .listeners
            .iter()
            .map(|listener| listener.address.as_str())
            .collect::<BTreeSet<_>>();
        assert_eq!(addresses, BTreeSet::from(["[::]:10180", "[::]:10181"]));
    }

    #[test]
    fn workloads_with_the_same_listener_merge_routes() {
        let partial = build_partial(
            &config(),
            vec![
                workload(
                    "fnos-main",
                    &[
                        ("roger.enable", "true"),
                        ("roger.listener", "fnos"),
                        ("roger.listen", "[::]:10180"),
                    ],
                ),
                workload(
                    "fnos-admin",
                    &[
                        ("roger.enable", "true"),
                        ("roger.listener", "fnos"),
                        ("roger.listen", "[::]:10180"),
                    ],
                ),
            ],
            "v1".to_owned(),
        );
        assert_eq!(partial.listeners.len(), 1);
        assert_eq!(partial.listeners[0].id, "fnos");
        assert_eq!(partial.listeners[0].routes.len(), 2);
        assert_eq!(partial.clusters.len(), 2);
    }

    #[test]
    fn conflicting_listener_declarations_skip_only_the_conflicting_workload() {
        let partial = build_partial(
            &config(),
            vec![
                workload(
                    "fnos-main",
                    &[
                        ("roger.enable", "true"),
                        ("roger.listener", "fnos"),
                        ("roger.listen", "[::]:10180"),
                    ],
                ),
                workload(
                    "fnos-conflict",
                    &[
                        ("roger.enable", "true"),
                        ("roger.listener", "fnos"),
                        ("roger.listen", "[::]:10181"),
                    ],
                ),
                workload("normal", &[("roger.enable", "true")]),
            ],
            "v1".to_owned(),
        );
        assert_eq!(partial.listeners.len(), 2);
        let fnos = partial
            .listeners
            .iter()
            .find(|listener| listener.id == "fnos")
            .unwrap();
        assert_eq!(fnos.address, "[::]:10180");
        assert_eq!(fnos.routes.len(), 1);
        assert_eq!(fnos.routes[0].id, "fnos-main");
        assert!(
            partial
                .listeners
                .iter()
                .any(|listener| listener.id == "web")
        );
        assert_eq!(
            partial
                .clusters
                .iter()
                .map(|cluster| cluster.id.as_str())
                .collect::<BTreeSet<_>>(),
            BTreeSet::from(["fnos-main", "normal"])
        );
    }

    #[test]
    fn listeners_without_custom_labels_keep_legacy_defaults() {
        let config = DockerProviderConfig {
            http_listen: "0.0.0.0:18080".to_owned(),
            https_listen: "0.0.0.0:18443".to_owned(),
            ..config()
        };
        let partial = build_partial(
            &config,
            vec![
                workload("http-api", &[("roger.enable", "true")]),
                workload(
                    "https-api",
                    &[("roger.enable", "true"), ("roger.tls", "true")],
                ),
            ],
            "v1".to_owned(),
        );
        assert_eq!(partial.listeners.len(), 2);
        assert_eq!(partial.listeners[0].id, "web");
        assert_eq!(partial.listeners[0].address, "0.0.0.0:18080");
        assert_eq!(partial.listeners[0].protocol, ListenerProtocol::Http);
        assert_eq!(partial.listeners[1].id, "websecure");
        assert_eq!(partial.listeners[1].address, "0.0.0.0:18443");
        assert_eq!(partial.listeners[1].protocol, ListenerProtocol::Https);
    }

    #[test]
    fn invalid_weights_are_rejected_before_ir_generation() {
        assert_eq!(label_weight(&labels(&[("roger.weight", "0")])), None);
        assert_eq!(
            label_weight(&labels(&[("roger.weight", "not-a-number")])),
            None
        );
        assert_eq!(label_weight(&labels(&[])), Some(1));
        assert_eq!(label_weight(&labels(&[("roger.weight", "12")])), Some(12));
    }
}
