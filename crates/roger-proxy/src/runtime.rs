//! Immutable runtime snapshots and transactional snapshot application.

use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    fmt,
    net::SocketAddr,
    sync::{Arc, Mutex},
    time::Duration,
};

use arc_swap::ArcSwap;
use pingora::lb::{
    Backend, Backends, HealthRegistry, LoadBalancer,
    discovery::Static,
    selection::{BackendIter, BackendSelection, Random, RoundRobin},
};
use roger_ir::{
    Cluster, ClusterProtocol, CompiledIR, Filter, Listener, ListenerProtocol, LoadBalancingPolicy,
    Route, RouteAction, TlsBundle,
};
use serde::{Deserialize, Serialize};
use tokio::sync::Mutex as AsyncMutex;

use crate::{
    BuildError, Matcher, PreparsedCertificate, SniIndex, error::cache_io, tls::DynamicTls,
};

/// A disk snapshot used for start-up failover.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CachedSnapshot {
    /// Snapshot content.
    pub ir: CompiledIR,
    /// Control-plane digest associated with the snapshot.
    pub hash: String,
}

impl CachedSnapshot {
    /// Creates a cache record.
    pub fn new(ir: CompiledIR, hash: impl Into<String>) -> Self {
        Self {
            ir,
            hash: hash.into(),
        }
    }

    pub(crate) async fn read(path: &std::path::Path) -> Result<Self, crate::SyncError> {
        let bytes = tokio::fs::read(path)
            .await
            .map_err(|error| cache_io(path, error))?;
        let snapshot = serde_json::from_slice(&bytes).map_err(|error| {
            cache_io(
                path,
                std::io::Error::new(std::io::ErrorKind::InvalidData, error),
            )
        })?;
        Ok(snapshot)
    }

    pub(crate) async fn write(&self, path: &std::path::Path) -> Result<(), crate::SyncError> {
        if let Some(parent) = path.parent() {
            tokio::fs::create_dir_all(parent)
                .await
                .map_err(|error| cache_io(path, error))?;
        }
        let bytes = serde_json::to_vec(self).map_err(|error| {
            cache_io(
                path,
                std::io::Error::new(std::io::ErrorKind::InvalidData, error),
            )
        })?;
        let temporary = path.with_extension(format!("tmp-{}", std::process::id()));
        tokio::fs::write(&temporary, bytes)
            .await
            .map_err(|error| cache_io(path, error))?;
        tokio::fs::rename(&temporary, path)
            .await
            .map_err(|error| cache_io(path, error))
    }
}

/// Result of compiling and atomically publishing a snapshot.
#[derive(Debug)]
pub struct BuildOutcome {
    /// Published immutable state.
    pub state: Arc<RuntimeState>,
    /// Number of unchanged clusters reused from the prior generation.
    pub reused_clusters: usize,
}

/// Shared, lock-free data-plane state.
pub struct RuntimeState {
    ir: Arc<CompiledIR>,
    snapshot_hash: Arc<str>,
    listeners: HashMap<String, Arc<ListenerRuntime>>,
    listener_bindings: Vec<ListenerBinding>,
    clusters: HashMap<String, Arc<ClusterRuntime>>,
    filters: HashMap<String, Arc<Filter>>,
    tls: HashMap<String, SniIndex<Arc<PreparsedCertificate>>>,
    health_registry: Arc<HealthRegistry>,
}

impl fmt::Debug for RuntimeState {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("RuntimeState")
            .field("version", &self.ir.version)
            .field("snapshot_hash", &self.snapshot_hash)
            .field("listeners", &self.listeners.keys().collect::<Vec<_>>())
            .field("clusters", &self.clusters.keys().collect::<Vec<_>>())
            .field("tls_listeners", &self.tls.keys().collect::<Vec<_>>())
            .finish()
    }
}

/// Per-listener immutable route and TLS metadata.
pub struct ListenerRuntime {
    id: String,
    address: String,
    protocol: ListenerProtocol,
    matcher: Matcher,
}

impl fmt::Debug for ListenerRuntime {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ListenerRuntime")
            .field("id", &self.id)
            .field("address", &self.address)
            .field("protocol", &self.protocol)
            .finish()
    }
}

impl ListenerRuntime {
    /// Stable listener ID.
    pub fn id(&self) -> &str {
        &self.id
    }

    /// Configured bind address.
    pub fn address(&self) -> &str {
        &self.address
    }

    /// Listener protocol.
    pub fn protocol(&self) -> ListenerProtocol {
        self.protocol
    }

    /// Compiled route table.
    pub fn matcher(&self) -> &Matcher {
        &self.matcher
    }
}

#[derive(Debug)]
struct ListenerBinding {
    address: SocketAddr,
    listener: Arc<ListenerRuntime>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ListenerSpec {
    pub(crate) address: SocketAddr,
    pub(crate) protocol: ListenerProtocol,
}

/// Per-cluster immutable Pingora load balancer.
pub struct ClusterRuntime {
    cluster: Arc<Cluster>,
    balancer: ClusterBalancer,
}

impl fmt::Debug for ClusterRuntime {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ClusterRuntime")
            .field("cluster", &self.cluster.id)
            .finish()
    }
}

/// A reservation used by least-connections accounting.
#[derive(Debug, Clone)]
pub struct ConnectionToken {
    key: String,
    counters: Arc<LeastConnectionsCounters>,
}

impl ConnectionToken {
    pub(crate) fn release(self) {
        self.counters.release(&self.key);
    }
}

impl ClusterRuntime {
    /// Cluster IR value.
    pub fn cluster(&self) -> &Cluster {
        &self.cluster
    }

    /// Selects a healthy backend, excluding addresses already attempted by
    /// the current request.
    pub fn select(
        &self,
        key: &[u8],
        excluded: &BTreeSet<String>,
    ) -> Option<(Backend, Option<ConnectionToken>)> {
        let max_iterations = self.cluster.endpoints.len().saturating_mul(4).max(8);
        let backend = self.balancer.select(key, max_iterations, excluded)?;
        let token = self
            .balancer
            .reserve(&backend)
            .map(|counters| ConnectionToken {
                key: backend_key(&backend),
                counters,
            });
        Some((backend, token))
    }
}

enum ClusterBalancer {
    RoundRobin(Arc<LoadBalancer<RoundRobin>>),
    Random(Arc<LoadBalancer<Random>>),
    LeastConnections {
        balancer: Arc<LoadBalancer<LeastConnections>>,
        counters: Arc<LeastConnectionsCounters>,
    },
}

impl ClusterBalancer {
    fn select(
        &self,
        key: &[u8],
        max_iterations: usize,
        excluded: &BTreeSet<String>,
    ) -> Option<Backend> {
        let accept =
            |backend: &Backend, healthy: bool| healthy && !excluded.contains(&backend_key(backend));
        match self {
            Self::RoundRobin(balancer) => balancer.select_with(key, max_iterations, accept),
            Self::Random(balancer) => balancer.select_with(key, max_iterations, accept),
            Self::LeastConnections { balancer, .. } => {
                balancer.select_with(key, max_iterations, accept)
            }
        }
    }

    fn reserve(&self, backend: &Backend) -> Option<Arc<LeastConnectionsCounters>> {
        match self {
            Self::LeastConnections { counters, .. } => {
                counters.acquire(backend);
                Some(Arc::clone(counters))
            }
            Self::RoundRobin(_) | Self::Random(_) => None,
        }
    }
}

impl RuntimeState {
    fn empty(health_registry: Arc<HealthRegistry>) -> Self {
        Self {
            ir: Arc::new(CompiledIR::default()),
            snapshot_hash: Arc::from(""),
            listeners: HashMap::new(),
            listener_bindings: Vec::new(),
            clusters: HashMap::new(),
            filters: HashMap::new(),
            tls: HashMap::new(),
            health_registry,
        }
    }

    /// Active compiled IR.
    pub fn ir(&self) -> &CompiledIR {
        &self.ir
    }

    /// Snapshot hash associated with this generation.
    pub fn snapshot_hash(&self) -> &str {
        &self.snapshot_hash
    }

    /// Whether this generation contains at least one HTTP listener.
    pub fn has_listeners(&self) -> bool {
        !self.listener_bindings.is_empty()
    }

    /// All compiled listeners in stable IR order.
    pub fn listeners(&self) -> impl Iterator<Item = &Arc<ListenerRuntime>> {
        self.ir
            .listeners
            .iter()
            .filter_map(|listener| self.listeners.get(&listener.id))
    }

    pub(crate) fn listener_specs(&self) -> impl Iterator<Item = (&str, ListenerSpec)> {
        self.listener_bindings.iter().map(|binding| {
            (
                binding.listener.id.as_str(),
                ListenerSpec {
                    address: binding.address,
                    protocol: binding.listener.protocol,
                },
            )
        })
    }

    pub(crate) fn listener_for_server_addr(
        &self,
        address: &SocketAddr,
    ) -> Option<&Arc<ListenerRuntime>> {
        if let Some(binding) = self
            .listener_bindings
            .iter()
            .find(|binding| binding.address == *address)
        {
            return Some(&binding.listener);
        }
        self.listener_bindings
            .iter()
            .find(|binding| {
                binding.address.port() == address.port() && binding.address.ip().is_unspecified()
            })
            .map(|binding| &binding.listener)
            .or_else(|| {
                (self.listener_bindings.len() == 1).then(|| &self.listener_bindings[0].listener)
            })
    }

    pub(crate) fn cluster(&self, id: &str) -> Option<&Arc<ClusterRuntime>> {
        self.clusters.get(id)
    }

    pub(crate) fn filters_for(&self, route: &Route) -> impl Iterator<Item = &Arc<Filter>> {
        route
            .filter_ids
            .iter()
            .filter_map(|filter_id| self.filters.get(filter_id))
    }

    pub(crate) fn tls_for_listener(
        &self,
        listener_id: &str,
    ) -> Option<&SniIndex<Arc<PreparsedCertificate>>> {
        self.tls.get(listener_id)
    }

    /// Shared health registry used by every cluster generation.
    pub fn health_registry(&self) -> &Arc<HealthRegistry> {
        &self.health_registry
    }
}

/// Thread-safe façade around the active runtime snapshot.
#[derive(Clone)]
pub struct ProxyRuntime {
    state: Arc<ArcSwap<RuntimeState>>,
    health_registry: Arc<HealthRegistry>,
    apply_lock: Arc<AsyncMutex<()>>,
}

impl fmt::Debug for ProxyRuntime {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ProxyRuntime")
            .field("version", &self.state.load().ir.version)
            .field("snapshot_hash", &self.state.load().snapshot_hash)
            .finish()
    }
}

impl Default for ProxyRuntime {
    fn default() -> Self {
        Self::new()
    }
}

impl ProxyRuntime {
    /// Creates an empty runtime suitable for receiving its first snapshot.
    pub fn new() -> Self {
        let health_registry = Arc::new(HealthRegistry::new());
        Self {
            state: Arc::new(ArcSwap::from_pointee(RuntimeState::empty(Arc::clone(
                &health_registry,
            )))),
            health_registry,
            apply_lock: Arc::new(AsyncMutex::new(())),
        }
    }

    /// Loads the local cache when present and publishes it transactionally.
    pub async fn load_cache(&self, path: &std::path::Path) -> Result<bool, crate::SyncError> {
        if !path.exists() {
            return Ok(false);
        }
        let snapshot = CachedSnapshot::read(path).await?;
        snapshot.ir.validate()?;
        self.apply_ir(snapshot.ir, snapshot.hash).await?;
        Ok(true)
    }

    /// Persists the current generation to the snapshot cache.
    pub async fn write_cache(&self, path: &std::path::Path) -> Result<(), crate::SyncError> {
        let snapshot = self.snapshot();
        CachedSnapshot::new(snapshot.ir().clone(), snapshot.snapshot_hash())
            .write(path)
            .await
    }

    /// Compiles an IR value and atomically publishes it only after every
    /// certificate and cluster has been prepared successfully.
    pub async fn apply_ir(
        &self,
        ir: CompiledIR,
        snapshot_hash: impl Into<String>,
    ) -> Result<BuildOutcome, BuildError> {
        let outcome = self.prepare_ir(ir, snapshot_hash).await?;
        self.publish_prepared(Arc::clone(&outcome.state));
        Ok(outcome)
    }

    pub(crate) async fn prepare_ir(
        &self,
        ir: CompiledIR,
        snapshot_hash: impl Into<String>,
    ) -> Result<BuildOutcome, BuildError> {
        let _apply_guard = self.apply_lock.lock().await;
        let previous = self.state.load_full();
        let snapshot_hash = snapshot_hash.into();
        let mut outcome =
            build_runtime_state(ir, Arc::clone(&self.health_registry), Some(&previous)).await?;
        let state = Arc::get_mut(&mut outcome.state).ok_or_else(|| BuildError::LoadBalancer {
            cluster: "<runtime>".to_owned(),
            message: "new runtime state has unexpected shared ownership".to_owned(),
        })?;
        state.snapshot_hash = Arc::from(snapshot_hash);
        let state = Arc::clone(&outcome.state);
        outcome.state = state;
        Ok(outcome)
    }

    pub(crate) fn publish_prepared(&self, state: Arc<RuntimeState>) {
        self.state.store(state);
    }

    /// Returns an immutable, cheap reference to the current generation.
    pub fn snapshot(&self) -> arc_swap::Guard<Arc<RuntimeState>> {
        self.state.load()
    }

    /// Shared runtime state handle used by dynamic TLS callbacks.
    pub fn state_handle(&self) -> Arc<ArcSwap<RuntimeState>> {
        Arc::clone(&self.state)
    }

    /// Shared health registry handle.
    pub fn health_registry(&self) -> Arc<HealthRegistry> {
        Arc::clone(&self.health_registry)
    }

    /// Creates a listener-scoped dynamic TLS callback.
    pub fn dynamic_tls(&self, listener_id: impl Into<String>) -> DynamicTls {
        DynamicTls::new(listener_id, self.state_handle())
    }
}

/// Builds a complete immutable runtime generation.
pub async fn build_runtime_state(
    ir: CompiledIR,
    health_registry: Arc<HealthRegistry>,
    previous: Option<&RuntimeState>,
) -> Result<BuildOutcome, BuildError> {
    ir.validate()?;
    check_capabilities(&ir)?;

    let mut certificates = HashMap::<String, Arc<PreparsedCertificate>>::new();
    for (id, bundle) in &ir.tls_bundles {
        let certificate = PreparsedCertificate::from_pem(
            id,
            bundle.certificate_chain.as_bytes(),
            bundle.private_key.as_bytes(),
        )?;
        if let Some(ca_bundle) = &bundle.ca_bundle {
            parse_ca_bundle(id, ca_bundle.as_bytes())?;
        }
        certificates.insert(id.clone(), Arc::new(certificate));
    }

    let mut tls = HashMap::new();
    for listener in &ir.listeners {
        if !matches!(
            listener.protocol,
            ListenerProtocol::Https | ListenerProtocol::TcpTls
        ) {
            continue;
        }
        tls.insert(
            listener.id.clone(),
            build_listener_tls(listener, &ir.tls_bundles, &certificates)?,
        );
    }

    let mut reused_clusters = 0;
    let mut clusters = HashMap::new();
    for cluster in &ir.clusters {
        let runtime = previous
            .and_then(|state| state.clusters.get(&cluster.id))
            .filter(|runtime| runtime.cluster.as_ref() == cluster)
            .cloned();
        let runtime = match runtime {
            Some(runtime) => {
                reused_clusters += 1;
                runtime
            }
            None => Arc::new(
                ClusterRuntime::build(cluster.clone(), Arc::clone(&health_registry)).await?,
            ),
        };
        clusters.insert(cluster.id.clone(), runtime);
    }

    let mut listeners = HashMap::new();
    let mut listener_bindings = Vec::new();
    for listener in &ir.listeners {
        let address =
            listener
                .address
                .parse::<SocketAddr>()
                .map_err(|error| BuildError::Address {
                    address: listener.address.clone(),
                    source: std::io::Error::new(std::io::ErrorKind::InvalidInput, error),
                })?;
        let runtime = Arc::new(ListenerRuntime {
            id: listener.id.clone(),
            address: listener.address.clone(),
            protocol: listener.protocol,
            matcher: Matcher::compile(listener.routes.clone())?,
        });
        listener_bindings.push(ListenerBinding {
            address,
            listener: Arc::clone(&runtime),
        });
        listeners.insert(listener.id.clone(), runtime);
    }

    let filters = ir
        .filters
        .iter()
        .cloned()
        .map(|filter| (filter.id.clone(), Arc::new(filter)))
        .collect();
    let state = Arc::new(RuntimeState {
        ir: Arc::new(ir),
        snapshot_hash: Arc::from(""),
        listeners,
        listener_bindings,
        clusters,
        filters,
        tls,
        health_registry,
    });

    Ok(BuildOutcome {
        state,
        reused_clusters,
    })
}

fn check_capabilities(ir: &CompiledIR) -> Result<(), BuildError> {
    for listener in &ir.listeners {
        match listener.protocol {
            ListenerProtocol::Http | ListenerProtocol::Https => {}
            ListenerProtocol::Tcp | ListenerProtocol::TcpTls => {
                return Err(BuildError::Unsupported(format!(
                    "listener `{}` uses raw TCP, which requires a TCP data-plane service",
                    listener.id
                )));
            }
        }
        for route in &listener.routes {
            if let RouteAction::Forward {
                rewrite_path: Some(path),
                ..
            } = &route.action
                && !path.starts_with('/')
            {
                return Err(BuildError::Unsupported(format!(
                    "route `{}` rewrite_path must begin with `/`",
                    route.id
                )));
            }
        }
    }
    for cluster in &ir.clusters {
        if cluster.protocol == ClusterProtocol::Tcp {
            return Err(BuildError::Unsupported(format!(
                "cluster `{}` uses raw TCP",
                cluster.id
            )));
        }
    }
    for filter in &ir.filters {
        if filter.kind != "header" {
            return Err(BuildError::Unsupported(format!(
                "filter `{}` uses unsupported kind `{}`",
                filter.id, filter.kind
            )));
        }
        HeaderFilter::from_ir(filter)?;
    }
    Ok(())
}

fn parse_ca_bundle(bundle_id: &str, pem: &[u8]) -> Result<(), BuildError> {
    X509::stack_from_pem(pem)
        .map(|_| ())
        .map_err(|error| BuildError::Tls {
            bundle: bundle_id.to_owned(),
            message: format!("CA bundle: {error}"),
        })
}

use pingora::tls::x509::X509;

fn build_listener_tls(
    listener: &Listener,
    bundles: &BTreeMap<String, TlsBundle>,
    certificates: &HashMap<String, Arc<PreparsedCertificate>>,
) -> Result<SniIndex<Arc<PreparsedCertificate>>, BuildError> {
    let selected_ids: BTreeSet<&str> = if listener.tls_bundle_ids.is_empty() {
        bundles.keys().map(String::as_str).collect()
    } else {
        listener.tls_bundle_ids.iter().map(String::as_str).collect()
    };
    let mut entries = Vec::new();
    let mut default = None;
    for bundle_id in selected_ids {
        let bundle = bundles.get(bundle_id).ok_or_else(|| {
            BuildError::Unsupported(format!(
                "listener `{}` references missing TLS bundle `{bundle_id}`",
                listener.id
            ))
        })?;
        let certificate = Arc::clone(certificates.get(bundle_id).ok_or_else(|| {
            BuildError::Unsupported(format!("TLS bundle `{bundle_id}` was not preparsed"))
        })?);
        for domain in &bundle.domains {
            entries.push((domain.clone(), Arc::clone(&certificate)));
        }
        if bundle.is_default {
            default = Some(certificate);
        }
    }
    SniIndex::new(entries, default).map_err(|message| BuildError::Tls {
        bundle: listener.id.clone(),
        message,
    })
}

impl ClusterRuntime {
    async fn build(
        cluster: Cluster,
        health_registry: Arc<HealthRegistry>,
    ) -> Result<Self, BuildError> {
        let mut backend_set = BTreeSet::new();
        for endpoint in &cluster.endpoints {
            let addresses: Vec<SocketAddr> = tokio::net::lookup_host(&endpoint.address)
                .await
                .map_err(|error| BuildError::Address {
                    address: endpoint.address.clone(),
                    source: error,
                })?
                .collect();
            if addresses.is_empty() {
                return Err(BuildError::Address {
                    address: endpoint.address.clone(),
                    source: std::io::Error::new(
                        std::io::ErrorKind::AddrNotAvailable,
                        "endpoint resolved to no addresses",
                    ),
                });
            }
            for address in addresses {
                let backend = Backend::new_with_weight(
                    &address.to_string(),
                    usize::try_from(endpoint.weight).map_err(|_| BuildError::Address {
                        address: endpoint.address.clone(),
                        source: std::io::Error::new(
                            std::io::ErrorKind::InvalidInput,
                            "endpoint weight does not fit usize",
                        ),
                    })?,
                )
                .map_err(|error| BuildError::LoadBalancer {
                    cluster: cluster.id.clone(),
                    message: error.to_string(),
                })?;
                backend_set.insert(backend);
            }
        }

        let discovery = Static::new(backend_set);
        let backends = Backends::new_with_health_registry(discovery, Arc::clone(&health_registry));
        let balancer = match cluster.load_balancing {
            LoadBalancingPolicy::RoundRobin => {
                let balancer = Arc::new(LoadBalancer::<RoundRobin>::from_backends(backends));
                balancer
                    .update()
                    .await
                    .map_err(|error| BuildError::LoadBalancer {
                        cluster: cluster.id.clone(),
                        message: error.to_string(),
                    })?;
                ClusterBalancer::RoundRobin(balancer)
            }
            LoadBalancingPolicy::Random => {
                let balancer = Arc::new(LoadBalancer::<Random>::from_backends(backends));
                balancer
                    .update()
                    .await
                    .map_err(|error| BuildError::LoadBalancer {
                        cluster: cluster.id.clone(),
                        message: error.to_string(),
                    })?;
                ClusterBalancer::Random(balancer)
            }
            LoadBalancingPolicy::LeastConnections => {
                let counters = Arc::new(LeastConnectionsCounters::default());
                let balancer =
                    Arc::new(LoadBalancer::<LeastConnections>::from_backends_with_config(
                        backends,
                        Some(Arc::clone(&counters)),
                    ));
                balancer
                    .update()
                    .await
                    .map_err(|error| BuildError::LoadBalancer {
                        cluster: cluster.id.clone(),
                        message: error.to_string(),
                    })?;
                ClusterBalancer::LeastConnections { balancer, counters }
            }
        };

        Ok(Self {
            cluster: Arc::new(cluster),
            balancer,
        })
    }
}

fn backend_key(backend: &Backend) -> String {
    backend.addr.to_string()
}

#[derive(Debug, Default)]
struct LeastConnectionsCounters {
    active: Mutex<HashMap<String, usize>>,
}

impl LeastConnectionsCounters {
    fn snapshot(&self) -> HashMap<String, usize> {
        self.active
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
    }

    fn acquire(self: &Arc<Self>, backend: &Backend) -> ConnectionToken {
        let key = backend_key(backend);
        *self
            .active
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .entry(key.clone())
            .or_default() += 1;
        ConnectionToken {
            key,
            counters: Arc::clone(self),
        }
    }

    fn release(&self, key: &str) {
        let mut active = self
            .active
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(count) = active.get_mut(key) {
            *count = count.saturating_sub(1);
        }
    }
}

#[derive(Clone)]
struct LeastConnections {
    backends: Arc<[Backend]>,
    counters: Arc<LeastConnectionsCounters>,
}

impl BackendSelection for LeastConnections {
    type Iter = LeastConnectionsIter;
    type Config = Arc<LeastConnectionsCounters>;

    fn build(backends: &BTreeSet<Backend>) -> Self {
        Self::build_with_config(backends, &Arc::new(LeastConnectionsCounters::default()))
    }

    fn build_with_config(backends: &BTreeSet<Backend>, config: &Self::Config) -> Self {
        Self {
            backends: backends.iter().cloned().collect(),
            counters: Arc::clone(config),
        }
    }

    fn iter(self: &Arc<Self>, _key: &[u8]) -> Self::Iter {
        let active = self.counters.snapshot();
        let mut order: Vec<usize> = (0..self.backends.len()).collect();
        order.sort_by(|left, right| {
            let left_count = active
                .get(&backend_key(&self.backends[*left]))
                .copied()
                .unwrap_or_default();
            let right_count = active
                .get(&backend_key(&self.backends[*right]))
                .copied()
                .unwrap_or_default();
            let left_weight = self.backends[*left].weight.max(1);
            let right_weight = self.backends[*right].weight.max(1);
            (left_count * right_weight)
                .cmp(&(right_count * left_weight))
                .then_with(|| self.backends[*left].cmp(&self.backends[*right]))
        });
        LeastConnectionsIter {
            backends: Arc::clone(&self.backends),
            order,
            cursor: 0,
        }
    }
}

struct LeastConnectionsIter {
    backends: Arc<[Backend]>,
    order: Vec<usize>,
    cursor: usize,
}

impl BackendIter for LeastConnectionsIter {
    fn next(&mut self) -> Option<&Backend> {
        let index = *self.order.get(self.cursor)?;
        self.cursor += 1;
        Some(&self.backends[index])
    }
}

/// Parsed and validated basic header filter configuration.
#[derive(Debug, Clone)]
pub(crate) struct HeaderFilter {
    pub(crate) direction: HeaderDirection,
    pub(crate) action: HeaderAction,
    pub(crate) name: http::HeaderName,
    pub(crate) value: Option<http::HeaderValue>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum HeaderDirection {
    Request,
    Response,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum HeaderAction {
    Set,
    Add,
    Remove,
}

impl HeaderFilter {
    pub(crate) fn from_ir(filter: &Filter) -> Result<Self, BuildError> {
        let direction = HeaderDirection::parse(
            filter
                .config
                .get("direction")
                .map(String::as_str)
                .unwrap_or("request"),
        )?;
        let action = HeaderAction::parse(
            filter
                .config
                .get("action")
                .map(String::as_str)
                .unwrap_or("set"),
        )?;
        let name = filter
            .config
            .get("name")
            .or_else(|| filter.config.get("header"))
            .ok_or_else(|| {
                BuildError::Unsupported(format!("header filter `{}` is missing `name`", filter.id))
            })?
            .parse()
            .map_err(|error| {
                BuildError::Unsupported(format!(
                    "header filter `{}` has invalid header name: {error}",
                    filter.id
                ))
            })?;
        let value = filter
            .config
            .get("value")
            .map(|value| {
                value.parse().map_err(|error| {
                    BuildError::Unsupported(format!(
                        "header filter `{}` has invalid header value: {error}",
                        filter.id
                    ))
                })
            })
            .transpose()?;
        if action == HeaderAction::Set && value.is_none() {
            return Err(BuildError::Unsupported(format!(
                "header filter `{}` action `set` requires `value`",
                filter.id
            )));
        }
        Ok(Self {
            direction,
            action,
            name,
            value,
        })
    }
}

impl HeaderDirection {
    fn parse(value: &str) -> Result<Self, BuildError> {
        match value {
            "request" | "upstream" => Ok(Self::Request),
            "response" | "downstream" => Ok(Self::Response),
            _ => Err(BuildError::Unsupported(format!(
                "unknown header filter direction `{value}`"
            ))),
        }
    }
}

impl HeaderAction {
    fn parse(value: &str) -> Result<Self, BuildError> {
        match value {
            "set" => Ok(Self::Set),
            "add" | "append" => Ok(Self::Add),
            "remove" | "delete" => Ok(Self::Remove),
            _ => Err(BuildError::Unsupported(format!(
                "unknown header filter action `{value}`"
            ))),
        }
    }
}

pub(crate) fn cluster_protocol(protocol: ClusterProtocol) -> pingora::protocols::tls::ALPN {
    match protocol {
        ClusterProtocol::Http1 => pingora::protocols::tls::ALPN::H1,
        ClusterProtocol::Http2 | ClusterProtocol::Grpc => pingora::protocols::tls::ALPN::H2,
        ClusterProtocol::Tcp => pingora::protocols::tls::ALPN::H1,
    }
}

pub(crate) fn connect_timeout(cluster: &Cluster) -> Option<Duration> {
    cluster.connect_timeout_ms.map(Duration::from_millis)
}
