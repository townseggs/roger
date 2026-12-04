//! Docker labels are parsed into deterministic workload groups. Each enabled
//! container or Swarm service may expose multiple `roger.<name>.*` groups.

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
                    .is_some_and(|service| uses_host_network(&service.labels, config))
            })
            .filter_map(|task| task.node_id.clone())
            .collect()
    }
}

#[derive(Debug)]
pub(crate) struct DiscoveredWorkload {
    pub container_name: String,
    pub group: WorkloadGroup,
    pub endpoints: Vec<Endpoint>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct WorkloadGroup {
    pub name: String,
    pub port: u16,
    pub listen: Option<String>,
    pub listener: Option<String>,
    pub hosts: Vec<String>,
    pub path_prefix: Option<String>,
    pub tls: bool,
    pub weight: u32,
    pub middlewares: Vec<String>,
    pub network: Option<String>,
    pub labels: BTreeMap<String, String>,
}

const LEGACY_LABELS: &[&str] = &[
    "roger.port",
    "roger.listen",
    "roger.listener",
    "roger.host",
    "roger.path_prefix",
    "roger.tls",
    "roger.scheme",
    "roger.weight",
    "roger.middlewares",
];

const GROUP_FIELDS: &[&str] = &[
    "port",
    "listen",
    "listener",
    "host",
    "path_prefix",
    "tls",
    "weight",
    "middlewares",
    "network",
];

pub(crate) fn parse_workload_groups(labels: &BTreeMap<String, String>) -> Vec<WorkloadGroup> {
    warn_legacy_labels(labels);
    if !label_enabled(labels) {
        return Vec::new();
    }

    let container_network = labels
        .get("roger.network")
        .map(|network| network.trim())
        .filter(|network| !network.is_empty())
        .map(str::to_owned);
    let mut raw_groups = BTreeMap::<String, BTreeMap<String, String>>::new();
    for (key, value) in labels {
        let Some(rest) = key.strip_prefix("roger.") else {
            continue;
        };
        let parts = rest.split('.').collect::<Vec<_>>();
        if parts.len() != 2 || parts[0].is_empty() {
            continue;
        }
        let (name, field) = (parts[0], parts[1]);
        if !GROUP_FIELDS.contains(&field) {
            warn!(group = %name, field, "ignoring unknown workload group label");
            continue;
        }
        raw_groups
            .entry(name.to_owned())
            .or_default()
            .insert(field.to_owned(), value.clone());
    }

    raw_groups
        .into_iter()
        .filter_map(|(name, fields)| parse_group(&name, &fields, container_network.as_deref()))
        .collect()
}

fn parse_group(
    name: &str,
    fields: &BTreeMap<String, String>,
    container_network: Option<&str>,
) -> Option<WorkloadGroup> {
    let Some(port_value) = fields.get("port") else {
        warn!(group = %name, "ignoring workload group without required port");
        return None;
    };
    let port = match port_value.trim().parse::<u16>() {
        Ok(port) if port > 0 => port,
        _ => {
            warn!(group = %name, value = %port_value, "invalid workload group port");
            return None;
        }
    };
    let weight = match fields.get("weight") {
        Some(value) => match value.trim().parse::<u32>() {
            Ok(weight) if weight > 0 => weight,
            _ => {
                warn!(group = %name, value = %value, "invalid workload group weight");
                return None;
            }
        },
        None => 1,
    };
    let tls = match fields.get("tls").map(|value| value.trim()) {
        None | Some("") => false,
        Some(value) if truthy(value) => true,
        Some(value) if falsy(value) => false,
        Some(value) => {
            warn!(group = %name, value = %value, "invalid workload group tls value");
            return None;
        }
    };
    let network = trimmed(fields.get("network")).or_else(|| container_network.map(str::to_owned));

    Some(WorkloadGroup {
        name: name.to_owned(),
        port,
        listen: trimmed(fields.get("listen")),
        listener: trimmed(fields.get("listener")),
        hosts: split_list(fields.get("host")),
        path_prefix: trimmed(fields.get("path_prefix")),
        tls,
        weight,
        middlewares: split_list(fields.get("middlewares")),
        network,
        labels: fields.clone(),
    })
}

fn trimmed(value: Option<&String>) -> Option<String> {
    value
        .map(|value| value.trim())
        .filter(|value| !value.is_empty())
        .map(str::to_owned)
}

fn split_list(value: Option<&String>) -> Vec<String> {
    value
        .map(|value| {
            value
                .split(',')
                .map(str::trim)
                .filter(|value| !value.is_empty())
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default()
}

fn warn_legacy_labels(labels: &BTreeMap<String, String>) {
    let legacy = LEGACY_LABELS
        .iter()
        .filter(|label| labels.contains_key(**label))
        .copied()
        .collect::<Vec<_>>();
    if !legacy.is_empty() {
        warn!(
            labels = ?legacy,
            "legacy flat roger labels are ignored; use roger.<name>.* labels"
        );
    }
}

pub(crate) fn standalone_endpoint(
    container: &StandaloneContainer,
    config: &DockerProviderConfig,
    group: &WorkloadGroup,
) -> Option<String> {
    if !container.healthy() {
        return None;
    }
    let selected_network = selected_network(
        group.network.as_deref(),
        config,
        container.networks.keys().map(String::as_str),
    );

    if config.use_bind_port_ip
        && let Some(binding) = container
            .ports
            .get(&group.port)
            .and_then(|bindings| bindings.iter().min_by_key(|binding| &binding.host_ip))
    {
        let host = normalize_host(&binding.host_ip, config)?;
        return Some(format_address(&host, binding.host_port));
    }

    if selected_network.as_deref() == Some("host")
        || container.network_mode.as_deref() == Some("host")
    {
        return Some(format_address(&fallback_host(config), group.port));
    }

    let address = match selected_network {
        Some(network) => container.networks.get(&network)?,
        None => container.networks.values().next()?,
    };
    Some(format_address(
        &normalize_host(address, config)?,
        group.port,
    ))
}

pub(crate) fn swarm_endpoints(
    snapshot: &SwarmSnapshot,
    service: &SwarmService,
    group: &WorkloadGroup,
    config: &DockerProviderConfig,
) -> Vec<Endpoint> {
    let selected = selected_network(
        group.network.as_deref(),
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
            address: format_address(&address, group.port),
            weight: group.weight,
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
    let mut listener_addresses = BTreeMap::<String, (String, ListenerProtocol)>::new();

    for workload in workloads {
        if workload.endpoints.is_empty() {
            continue;
        }
        let (listener_id, listener_address, listener_protocol) =
            workload_listener(config, &workload.group);
        if let Some((existing_id, existing_protocol)) = listener_addresses.get(&listener_address)
            && (existing_id != &listener_id || *existing_protocol != listener_protocol)
        {
            warn!(
                workload = %workload.container_name,
                group = %workload.group.name,
                listener_id = %listener_id,
                address = %listener_address,
                "conflicting listener address; skipping workload group"
            );
            continue;
        }
        if let Some(existing) = listeners.get(&listener_id) {
            if existing.address != listener_address || existing.protocol != listener_protocol {
                warn!(
                    workload = %workload.container_name,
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
        listener_addresses.insert(
            listener_address.clone(),
            (listener_id.clone(), listener_protocol),
        );

        let resource_id = format!("{}-{}", workload.container_name, workload.group.name);
        let cluster_id = resource_id.clone();
        let metadata = workload_metadata(&config.provider_id, &resource_id, &workload.group);
        clusters.push(Cluster {
            id: cluster_id.clone(),
            endpoints: workload.endpoints,
            protocol: ClusterProtocol::Http1,
            load_balancing: LoadBalancingPolicy::RoundRobin,
            connect_timeout_ms: None,
            metadata: metadata.clone(),
        });
        let route = Route {
            id: resource_id,
            match_ast: route_match(&workload.group),
            action: RouteAction::Forward {
                cluster_id,
                rewrite_path: None,
            },
            filter_ids: workload.group.middlewares.clone(),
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
    group: &WorkloadGroup,
) -> (String, String, ListenerProtocol) {
    let protocol = if group.tls {
        ListenerProtocol::Https
    } else {
        ListenerProtocol::Http
    };
    let configured_address = group.listen.as_deref();
    let address = configured_address
        .map(str::to_owned)
        .unwrap_or_else(|| match protocol {
            ListenerProtocol::Https => config.https_listen.clone(),
            _ => config.http_listen.clone(),
        });
    let listener_id = group.listener.clone().unwrap_or_else(|| {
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

fn workload_metadata(provider_id: &str, resource_id: &str, group: &WorkloadGroup) -> Metadata {
    Metadata {
        name: resource_id.to_owned(),
        source: Some(provider_id.to_owned()),
        labels: group.labels.clone(),
        ..Metadata::default()
    }
}

fn route_match(group: &WorkloadGroup) -> MatchAST {
    let hosts = group
        .hosts
        .iter()
        .cloned()
        .map(|value| MatchAST::Host { value })
        .collect::<Vec<_>>();
    let host_match = match hosts.len() {
        0 => None,
        1 => hosts.into_iter().next(),
        _ => Some(MatchAST::Or { expressions: hosts }),
    };
    let path_match = group
        .path_prefix
        .clone()
        .map(|value| MatchAST::PathPrefix { value });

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
    configured: Option<&str>,
    config: &DockerProviderConfig,
    available: impl Iterator<Item = &'a str>,
) -> Option<String> {
    configured
        .filter(|network| !network.trim().is_empty())
        .map(str::to_owned)
        .or_else(|| config.network.clone())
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

fn truthy(value: &str) -> bool {
    matches!(
        value.trim().to_ascii_lowercase().as_str(),
        "1" | "true" | "yes" | "on"
    )
}

fn falsy(value: &str) -> bool {
    matches!(
        value.trim().to_ascii_lowercase().as_str(),
        "0" | "false" | "no" | "off"
    )
}

fn uses_host_network(labels: &BTreeMap<String, String>, config: &DockerProviderConfig) -> bool {
    config.network.as_deref() == Some("host")
        || parse_workload_groups(labels)
            .iter()
            .any(|group| group.network.as_deref() == Some("host"))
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
                ("roger.main.host", "api.example.com,www.example.com"),
                ("roger.main.path_prefix", "/v1"),
                ("roger.main.port", "8080"),
                ("roger.main.weight", "7"),
                ("roger.main.middlewares", "auth@file,ratelimit@file"),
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

    fn group(name: &str, pairs: &[(&str, &str)]) -> WorkloadGroup {
        let fields = pairs
            .iter()
            .map(|(key, value)| ((*key).to_owned(), (*value).to_owned()))
            .collect::<BTreeMap<_, _>>();
        parse_group(name, &fields, None).unwrap()
    }

    fn workload(
        container_name: &str,
        group_name: &str,
        pairs: &[(&str, &str)],
    ) -> DiscoveredWorkload {
        DiscoveredWorkload {
            container_name: container_name.to_owned(),
            group: group(group_name, pairs),
            endpoints: vec![Endpoint {
                address: "10.0.0.8:8080".to_owned(),
                weight: 1,
            }],
        }
    }

    #[test]
    fn standalone_uses_selected_network_and_filters_health() {
        let mut container = container();
        let group = group("main", &[("port", "8080"), ("network", "back")]);
        assert_eq!(
            standalone_endpoint(&container, &config(), &group).as_deref(),
            Some("10.1.0.8:8080")
        );
        container.health = Some("unhealthy".to_owned());
        assert_eq!(standalone_endpoint(&container, &config(), &group), None);
        container.health = None;
        container.running = false;
        assert_eq!(standalone_endpoint(&container, &config(), &group), None);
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
                        ("roger.checkout.port", "8080"),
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
        let group = parse_workload_groups(&container.labels).remove(0);
        assert_eq!(
            standalone_endpoint(&container, &config(), &group).as_deref(),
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
        let group = group("main", &[("port", "8080")]);
        let config = DockerProviderConfig {
            use_bind_port_ip: true,
            ..config()
        };
        assert_eq!(
            standalone_endpoint(&container, &config, &group).as_deref(),
            Some("192.0.2.50:18080")
        );
    }

    #[test]
    fn host_network_uses_node_fallback() {
        let mut container = container();
        container.network_mode = Some("host".to_owned());
        let group = group("main", &[("port", "9000")]);
        assert_eq!(
            standalone_endpoint(&container, &config(), &group).as_deref(),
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
                &group("main", &[("port", "8080")]),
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
                    labels(&[("roger.enable", "true"), ("roger.api.port", "8080")])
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
        let group = parse_workload_groups(&service.labels).remove(0);
        assert_eq!(service.name, "public-api");
        assert_eq!(
            swarm_endpoints(
                &snapshot,
                service,
                &group,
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
                &group,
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
                &group("main", &[("port", "8081")]),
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
        let group = group("main", &[("port", "8080"), ("network", "host")]);
        assert_eq!(
            swarm_endpoints(&snapshot, &service, &group, &config())[0].address,
            "203.0.113.10:8080"
        );
    }

    #[test]
    fn labels_translate_to_routes_listeners_and_clusters() {
        let container = container();
        let group = parse_workload_groups(&container.labels).remove(0);
        let partial = build_partial(
            &config(),
            vec![DiscoveredWorkload {
                container_name: container.name,
                group,
                endpoints: vec![Endpoint {
                    address: "10.0.0.8:8080".to_owned(),
                    weight: 7,
                }],
            }],
            "v1".to_owned(),
        );
        assert_eq!(partial.listeners.len(), 1);
        assert_eq!(partial.listeners[0].id, "web");
        assert_eq!(partial.listeners[0].routes[0].id, "api-main");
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
        let group = group(
            "secure",
            &[
                ("host", "api.example.com"),
                ("tls", "true"),
                ("port", "8443"),
            ],
        );
        let partial = build_partial(
            &config(),
            vec![DiscoveredWorkload {
                container_name: "api".to_owned(),
                group,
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
    fn https_group_uses_explicit_port_and_disabled_containers_are_ignored() {
        let mut container = container();
        container.labels = labels(&[
            ("roger.enable", "true"),
            ("roger.secure.tls", "true"),
            ("roger.secure.port", "443"),
        ]);
        let secure_group = parse_workload_groups(&container.labels).remove(0);
        assert_eq!(
            standalone_endpoint(&container, &config(), &secure_group).as_deref(),
            Some("10.1.0.8:443")
        );

        let partial = build_partial(
            &config(),
            vec![DiscoveredWorkload {
                container_name: "disabled".to_owned(),
                group: group("main", &[("port", "8080")]),
                endpoints: vec![Endpoint {
                    address: "10.0.0.9:8080".to_owned(),
                    weight: 1,
                }],
            }],
            "v1".to_owned(),
        );
        assert_eq!(partial.listeners.len(), 1);
        assert_eq!(partial.clusters.len(), 1);
        assert_eq!(
            parse_workload_groups(&labels(&[
                ("roger.enable", "false"),
                ("roger.main.port", "8080"),
            ]))
            .len(),
            0
        );
    }

    #[test]
    fn custom_listen_without_listener_generates_a_stable_id() {
        let partial = build_partial(
            &config(),
            vec![workload(
                "fnos",
                "main",
                &[("listen", "[::]:10180"), ("port", "8080")],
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
                workload("api", "a", &[("listen", "[::]:10180"), ("port", "8080")]),
                workload("api", "b", &[("listen", "[::]:10181"), ("port", "8080")]),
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
                    "fnos",
                    "main",
                    &[
                        ("listener", "fnos"),
                        ("listen", "[::]:10180"),
                        ("port", "8080"),
                    ],
                ),
                workload(
                    "fnos",
                    "admin",
                    &[
                        ("listener", "fnos"),
                        ("listen", "[::]:10180"),
                        ("port", "8080"),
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
                    "fnos",
                    "main",
                    &[
                        ("listener", "fnos"),
                        ("listen", "[::]:10180"),
                        ("port", "8080"),
                    ],
                ),
                workload(
                    "fnos",
                    "conflict",
                    &[
                        ("listener", "fnos"),
                        ("listen", "[::]:10181"),
                        ("port", "8080"),
                    ],
                ),
                workload("normal", "main", &[("port", "8080")]),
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
            BTreeSet::from(["fnos-main", "normal-main"])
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
                workload("http-api", "main", &[("port", "8080")]),
                workload("https-api", "secure", &[("port", "8443"), ("tls", "true")]),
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

    fn discovered_groups(
        container_name: &str,
        labels: &BTreeMap<String, String>,
    ) -> Vec<DiscoveredWorkload> {
        parse_workload_groups(labels)
            .into_iter()
            .map(|group| {
                let weight = group.weight;
                let port = group.port;
                DiscoveredWorkload {
                    container_name: container_name.to_owned(),
                    group,
                    endpoints: vec![Endpoint {
                        address: format!("10.0.0.8:{port}"),
                        weight,
                    }],
                }
            })
            .collect()
    }

    #[test]
    fn one_container_can_expose_multiple_workload_groups() {
        let labels = labels(&[
            ("roger.enable", "true"),
            ("roger.fnos.listen", "[::]:10180"),
            ("roger.fnos.port", "5666"),
            ("roger.alist.listen", "[::]:10181"),
            ("roger.alist.port", "5244"),
        ]);
        let groups = parse_workload_groups(&labels);
        assert_eq!(
            groups
                .iter()
                .map(|group| group.name.as_str())
                .collect::<Vec<_>>(),
            ["alist", "fnos"]
        );

        let partial = build_partial(
            &config(),
            discovered_groups("storage", &labels),
            "v1".to_owned(),
        );
        assert_eq!(partial.listeners.len(), 2);
        assert_eq!(partial.clusters.len(), 2);
        assert_eq!(
            partial
                .clusters
                .iter()
                .map(|cluster| cluster.id.as_str())
                .collect::<BTreeSet<_>>(),
            BTreeSet::from(["storage-alist", "storage-fnos"])
        );
    }

    #[test]
    fn one_container_can_open_http_and_https_listeners() {
        let labels = labels(&[
            ("roger.enable", "true"),
            ("roger.fnos.listen", "[::]:10180"),
            ("roger.fnos.host", "fn.example.com"),
            ("roger.fnos.port", "5666"),
            ("roger.fnos-tls.tls", "true"),
            ("roger.fnos-tls.listen", "[::]:10443"),
            ("roger.fnos-tls.host", "fn.example.com"),
            ("roger.fnos-tls.port", "5666"),
        ]);
        let partial = build_partial(
            &config(),
            discovered_groups("fnos", &labels),
            "v1".to_owned(),
        );
        assert_eq!(partial.listeners.len(), 2);
        assert!(partial.listeners.iter().any(|listener| {
            listener.address == "[::]:10180" && listener.protocol == ListenerProtocol::Http
        }));
        assert!(partial.listeners.iter().any(|listener| {
            listener.address == "[::]:10443" && listener.protocol == ListenerProtocol::Https
        }));
    }

    #[test]
    fn invalid_group_is_skipped_without_affecting_siblings() {
        let labels = labels(&[
            ("roger.enable", "true"),
            ("roger.bad.port", "8080"),
            ("roger.bad.weight", "not-a-number"),
            ("roger.good.listen", "[::]:10180"),
            ("roger.good.port", "8081"),
        ]);
        let partial = build_partial(
            &config(),
            discovered_groups("api", &labels),
            "v1".to_owned(),
        );
        assert_eq!(partial.listeners.len(), 1);
        assert_eq!(partial.listeners[0].routes[0].id, "api-good");
        assert_eq!(partial.clusters[0].id, "api-good");
    }

    #[test]
    fn legacy_flat_labels_are_ignored() {
        let labels = labels(&[
            ("roger.enable", "true"),
            ("roger.port", "8080"),
            ("roger.listen", "[::]:10180"),
            ("roger.host", "legacy.example.com"),
            ("roger.weight", "7"),
        ]);
        assert!(parse_workload_groups(&labels).is_empty());
    }

    #[test]
    fn invalid_weights_are_rejected_before_ir_generation() {
        let parsed = parse_workload_groups(&labels(&[
            ("roger.enable", "true"),
            ("roger.bad.port", "8080"),
            ("roger.bad.weight", "0"),
            ("roger.good.port", "8081"),
            ("roger.good.weight", "12"),
        ]));
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].name, "good");
        assert_eq!(parsed[0].weight, 12);
    }
}
