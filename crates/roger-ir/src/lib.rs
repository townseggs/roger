//! Stable, transport-independent intermediate representation for Roger.
//!
//! Providers produce [`PartialIR`] snapshots. The [`Merger`] combines those
//! snapshots into a [`CompiledIR`], which consumers validate before applying.

use std::{
    collections::BTreeMap,
    error::Error,
    fmt::{self, Debug, Formatter},
};

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::sync::{mpsc, watch};

/// Labels and annotations attached to an IR resource.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Metadata {
    /// Human-readable resource name.
    #[serde(default)]
    pub name: String,
    /// Provider generation or resource version.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub generation: Option<String>,
    /// Provider that owns this metadata.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    /// Searchable labels.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub labels: BTreeMap<String, String>,
    /// Non-identifying annotations.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub annotations: BTreeMap<String, String>,
}

/// Opaque bytes that should not be exposed accidentally in diagnostics.
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct SecretBytes(Vec<u8>);

impl SecretBytes {
    /// Creates secret bytes from an owned byte vector.
    pub fn new(bytes: impl Into<Vec<u8>>) -> Self {
        Self(bytes.into())
    }

    /// Returns the byte contents.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// Consumes the wrapper and returns the byte contents.
    pub fn into_inner(self) -> Vec<u8> {
        self.0
    }

    /// Returns the number of bytes in the secret.
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Returns whether the secret is empty.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl Debug for SecretBytes {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("SecretBytes")
            .field("redacted_len", &self.0.len())
            .finish()
    }
}

impl From<Vec<u8>> for SecretBytes {
    fn from(value: Vec<u8>) -> Self {
        Self(value)
    }
}

impl AsRef<[u8]> for SecretBytes {
    fn as_ref(&self) -> &[u8] {
        self.as_bytes()
    }
}

/// Certificate material associated with a TLS listener.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TlsBundle {
    /// PEM-encoded leaf and intermediate certificates.
    pub certificate_chain: SecretBytes,
    /// PEM-encoded private key.
    pub private_key: SecretBytes,
    /// Optional PEM-encoded client CA bundle.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ca_bundle: Option<SecretBytes>,
    /// Exact or wildcard domains served by this bundle.
    ///
    /// Wildcards must use the `*.example.com` form.
    #[serde(default)]
    pub domains: Vec<String>,
    /// Whether this bundle is the fallback when SNI is absent or unmatched.
    #[serde(default)]
    pub is_default: bool,
}

/// Protocol accepted by a listener.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ListenerProtocol {
    /// Plain HTTP.
    #[default]
    Http,
    /// TLS-terminated HTTP.
    Https,
    /// Plain TCP.
    Tcp,
    /// TLS-terminated TCP.
    TcpTls,
}

/// One upstream endpoint.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Endpoint {
    /// Host and port, for example `10.0.0.8:8080`.
    pub address: String,
    /// Relative load-balancing weight.
    #[serde(default = "default_endpoint_weight")]
    pub weight: u32,
}

const fn default_endpoint_weight() -> u32 {
    1
}

/// Protocol used when connecting to a cluster.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClusterProtocol {
    /// HTTP/1.1.
    #[default]
    Http1,
    /// HTTP/2.
    Http2,
    /// gRPC over HTTP/2.
    Grpc,
    /// Raw TCP.
    Tcp,
}

/// Endpoint selection policy for a cluster.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LoadBalancingPolicy {
    /// Rotate through healthy endpoints.
    #[default]
    RoundRobin,
    /// Prefer endpoints with fewer active requests.
    LeastConnections,
    /// Select a weighted endpoint at random.
    Random,
}

/// A logical group of upstream endpoints.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Cluster {
    /// Stable cluster ID referenced by forwarding routes.
    pub id: String,
    /// Member endpoints.
    #[serde(default)]
    pub endpoints: Vec<Endpoint>,
    /// Upstream wire protocol.
    #[serde(default)]
    pub protocol: ClusterProtocol,
    /// Endpoint selection policy.
    #[serde(default)]
    pub load_balancing: LoadBalancingPolicy,
    /// Outbound connection timeout in milliseconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub connect_timeout_ms: Option<u64>,
    /// Resource metadata.
    #[serde(default)]
    pub metadata: Metadata,
}

/// Behavior when a filter fails.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FailureMode {
    /// Reject the request.
    #[default]
    Reject,
    /// Continue processing without the filter.
    Bypass,
}

/// A reusable request-processing extension.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Filter {
    /// Stable filter ID referenced by routes.
    pub id: String,
    /// Filter implementation name.
    pub kind: String,
    /// Behavior when the filter cannot run.
    #[serde(default)]
    pub failure_mode: FailureMode,
    /// Implementation-specific scalar configuration.
    #[serde(default)]
    pub config: BTreeMap<String, String>,
    /// Resource metadata.
    #[serde(default)]
    pub metadata: Metadata,
}

/// A composable request match expression.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum MatchAST {
    /// Match every request.
    Any,
    /// Exact HTTP host match.
    Host {
        /// Expected host.
        value: String,
    },
    /// Exact URL path match.
    PathExact {
        /// Expected path.
        value: String,
    },
    /// URL path prefix match.
    PathPrefix {
        /// Expected path prefix.
        value: String,
    },
    /// Exact HTTP method match.
    Method {
        /// Expected method.
        value: String,
    },
    /// Header presence or exact-value match.
    Header {
        /// Header name.
        name: String,
        /// Expected value; `None` checks only for presence.
        value: Option<String>,
    },
    /// Query parameter presence or exact-value match.
    Query {
        /// Query-parameter name.
        name: String,
        /// Expected value; `None` checks only for presence.
        value: Option<String>,
    },
    /// All child expressions must match.
    And {
        /// Child expressions.
        expressions: Vec<MatchAST>,
    },
    /// At least one child expression must match.
    Or {
        /// Child expressions.
        expressions: Vec<MatchAST>,
    },
    /// Negates one expression.
    Not {
        /// Expression to negate.
        expression: Box<MatchAST>,
    },
}

/// Action to take after a route matches.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum RouteAction {
    /// Send the request to a cluster.
    Forward {
        /// Cluster ID.
        cluster_id: String,
        /// Optional replacement path.
        rewrite_path: Option<String>,
    },
    /// Return an HTTP redirect.
    Redirect {
        /// Redirect status code.
        status_code: u16,
        /// Redirect location.
        location: String,
    },
    /// Return a local HTTP response.
    DirectResponse {
        /// Response status code.
        status_code: u16,
        /// Response headers.
        headers: BTreeMap<String, String>,
        /// Response body.
        body: SecretBytes,
    },
}

/// A listener-local route.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Route {
    /// Stable route ID within its listener.
    pub id: String,
    /// Request match expression.
    #[serde(rename = "match")]
    pub match_ast: MatchAST,
    /// Action taken for a match.
    pub action: RouteAction,
    /// Filters to execute in order.
    #[serde(default)]
    pub filter_ids: Vec<String>,
    /// Resource metadata.
    #[serde(default)]
    pub metadata: Metadata,
}

/// A network listener and its ordered routes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Listener {
    /// Stable listener ID.
    pub id: String,
    /// Listen address, for example `0.0.0.0:8080`.
    pub address: String,
    /// Accepted wire protocol.
    #[serde(default)]
    pub protocol: ListenerProtocol,
    /// TLS bundle IDs available to this listener.
    ///
    /// An empty list on a TLS listener selects from all TLS bundles in the
    /// compiled IR by SNI.
    #[serde(default)]
    pub tls_bundle_ids: Vec<String>,
    /// Routes evaluated in order.
    #[serde(default)]
    pub routes: Vec<Route>,
    /// Resource metadata.
    #[serde(default)]
    pub metadata: Metadata,
}

/// One provider's partial configuration snapshot.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PartialIR {
    /// Provider identity.
    pub source: String,
    /// Provider-specific snapshot version.
    pub version: String,
    /// Partial listener resources.
    #[serde(default)]
    pub listeners: Vec<Listener>,
    /// Partial cluster resources.
    #[serde(default)]
    pub clusters: Vec<Cluster>,
    /// Partial filter resources.
    #[serde(default)]
    pub filters: Vec<Filter>,
    /// Named TLS bundles.
    #[serde(default)]
    pub tls_bundles: BTreeMap<String, TlsBundle>,
    /// Named opaque secrets.
    #[serde(default)]
    pub secrets: BTreeMap<String, SecretBytes>,
    /// Snapshot metadata.
    #[serde(default)]
    pub metadata: Metadata,
}

/// Validated configuration consumed by the data plane.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompiledIR {
    /// Compiled configuration version.
    pub version: String,
    /// Network listeners.
    #[serde(default)]
    pub listeners: Vec<Listener>,
    /// Upstream clusters.
    #[serde(default)]
    pub clusters: Vec<Cluster>,
    /// Reusable filters.
    #[serde(default)]
    pub filters: Vec<Filter>,
    /// Named TLS bundles.
    #[serde(default)]
    pub tls_bundles: BTreeMap<String, TlsBundle>,
    /// Named opaque secrets.
    #[serde(default)]
    pub secrets: BTreeMap<String, SecretBytes>,
    /// Configuration metadata.
    #[serde(default)]
    pub metadata: Metadata,
}

/// A stable, serializable snapshot returned by a configuration provider.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProviderUpdate {
    /// Partial configuration carried by this update.
    pub partial_ir: PartialIR,
}

impl ProviderUpdate {
    /// Creates a provider update.
    pub const fn new(partial_ir: PartialIR) -> Self {
        Self { partial_ir }
    }

    /// Returns the provider identity carried by the partial IR.
    pub fn source(&self) -> &str {
        &self.partial_ir.source
    }

    /// Returns the provider revision carried by the partial IR.
    pub fn version(&self) -> &str {
        &self.partial_ir.version
    }
}

impl From<PartialIR> for ProviderUpdate {
    fn from(partial_ir: PartialIR) -> Self {
        Self::new(partial_ir)
    }
}

/// Interface implemented by all configuration providers.
#[async_trait]
pub trait ConfigProvider: Send + Sync {
    /// Provider-specific operational error.
    type Error: Error + Send + Sync + 'static;

    /// Stable provider identity.
    fn id(&self) -> &str;

    /// Loads the current complete snapshot from this provider.
    async fn load(&self) -> Result<ProviderUpdate, Self::Error>;

    /// Streams updates until the provider stops or shutdown is requested.
    async fn watch(
        &self,
        tx: mpsc::Sender<ProviderUpdate>,
        shutdown: watch::Receiver<bool>,
    ) -> Result<(), Self::Error>;
}

/// Why a compiled IR could not be safely applied.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ValidationError {
    /// A required field is empty.
    #[error("field `{field}` must not be empty")]
    EmptyField {
        /// Name of the invalid field.
        field: &'static str,
    },
    /// Two resources of the same kind use the same ID.
    #[error("duplicate {kind} ID `{id}`")]
    DuplicateId {
        /// Resource kind.
        kind: &'static str,
        /// Duplicated ID.
        id: String,
    },
    /// A reference points at a resource that does not exist.
    #[error("{owner} references missing {kind} `{id}`")]
    MissingReference {
        /// Referencing object.
        owner: String,
        /// Referenced resource kind.
        kind: &'static str,
        /// Missing ID.
        id: String,
    },
    /// A route uses an invalid HTTP status code.
    #[error("route `{route}` uses invalid status code {status}")]
    InvalidStatusCode {
        /// Route ID.
        route: String,
        /// Invalid status.
        status: u16,
    },
    /// An AND or OR expression has no children.
    #[error("route `{route}` contains an empty compound match expression")]
    EmptyCompoundMatch {
        /// Route ID.
        route: String,
    },
    /// A cluster has no endpoints.
    #[error("cluster `{cluster}` has no endpoints")]
    EmptyCluster {
        /// Cluster ID.
        cluster: String,
    },
    /// An endpoint has a zero load-balancing weight.
    #[error("cluster `{cluster}` endpoint `{address}` has zero weight")]
    ZeroEndpointWeight {
        /// Cluster ID.
        cluster: String,
        /// Endpoint address.
        address: String,
    },
    /// A TLS bundle contains an invalid exact or wildcard domain.
    #[error("TLS bundle `{bundle}` contains invalid domain `{domain}`")]
    InvalidTlsDomain {
        /// TLS bundle ID.
        bundle: String,
        /// Invalid domain.
        domain: String,
    },
    /// More than one TLS bundle claims the same SNI domain.
    #[error("TLS domain `{domain}` is claimed by both `{first_bundle}` and `{second_bundle}`")]
    DuplicateTlsDomain {
        /// Duplicated domain.
        domain: String,
        /// First bundle claiming the domain.
        first_bundle: String,
        /// Second bundle claiming the domain.
        second_bundle: String,
    },
    /// More than one TLS bundle is marked as the default.
    #[error("multiple TLS bundles are marked as default")]
    MultipleDefaultTlsBundles,
    /// A TLS listener uses global SNI lookup but no bundles are available.
    #[error("TLS listener `{listener}` has no TLS bundles available")]
    TlsListenerWithoutBundles {
        /// Listener ID.
        listener: String,
    },
}

impl CompiledIR {
    /// Validates resource shape and all cross-resource references.
    pub fn validate(&self) -> Result<(), ValidationError> {
        require_non_empty("version", &self.version)?;

        let cluster_ids = unique_ids(self.clusters.iter().map(|item| item.id.as_str()), "cluster")?;
        let filter_ids = unique_ids(self.filters.iter().map(|item| item.id.as_str()), "filter")?;
        unique_ids(
            self.listeners.iter().map(|item| item.id.as_str()),
            "listener",
        )?;

        let mut default_tls_bundle = None;
        let mut claimed_domains = BTreeMap::<String, String>::new();
        for (id, tls_bundle) in &self.tls_bundles {
            require_non_empty("tls_bundle_id", id)?;
            if tls_bundle.certificate_chain.is_empty() {
                return Err(ValidationError::EmptyField {
                    field: "certificate_chain",
                });
            }
            if tls_bundle.private_key.is_empty() {
                return Err(ValidationError::EmptyField {
                    field: "private_key",
                });
            }
            if tls_bundle.is_default {
                if default_tls_bundle.is_some() {
                    return Err(ValidationError::MultipleDefaultTlsBundles);
                }
                default_tls_bundle = Some(id.as_str());
            }
            for domain in &tls_bundle.domains {
                if !valid_tls_domain(domain) {
                    return Err(ValidationError::InvalidTlsDomain {
                        bundle: id.clone(),
                        domain: domain.clone(),
                    });
                }
                let normalized = domain.to_ascii_lowercase();
                if let Some(first_bundle) = claimed_domains.insert(normalized, id.clone()) {
                    return Err(ValidationError::DuplicateTlsDomain {
                        domain: domain.clone(),
                        first_bundle,
                        second_bundle: id.clone(),
                    });
                }
            }
        }
        for id in self.secrets.keys() {
            require_non_empty("secret_id", id)?;
        }

        for cluster in &self.clusters {
            require_non_empty("cluster.id", &cluster.id)?;
            if cluster.endpoints.is_empty() {
                return Err(ValidationError::EmptyCluster {
                    cluster: cluster.id.clone(),
                });
            }
            for endpoint in &cluster.endpoints {
                require_non_empty("cluster.endpoint.address", &endpoint.address)?;
                if endpoint.weight == 0 {
                    return Err(ValidationError::ZeroEndpointWeight {
                        cluster: cluster.id.clone(),
                        address: endpoint.address.clone(),
                    });
                }
            }
        }

        for filter in &self.filters {
            require_non_empty("filter.id", &filter.id)?;
            require_non_empty("filter.kind", &filter.kind)?;
        }

        for listener in &self.listeners {
            require_non_empty("listener.id", &listener.id)?;
            require_non_empty("listener.address", &listener.address)?;
            unique_ids(
                listener.tls_bundle_ids.iter().map(String::as_str),
                "tls_bundle",
            )?;
            for bundle_id in &listener.tls_bundle_ids {
                if !self.tls_bundles.contains_key(bundle_id) {
                    return Err(ValidationError::MissingReference {
                        owner: format!("listener `{}`", listener.id),
                        kind: "TLS bundle",
                        id: bundle_id.to_owned(),
                    });
                }
            }
            if matches!(
                listener.protocol,
                ListenerProtocol::Https | ListenerProtocol::TcpTls
            ) && listener.tls_bundle_ids.is_empty()
                && self.tls_bundles.is_empty()
            {
                return Err(ValidationError::TlsListenerWithoutBundles {
                    listener: listener.id.clone(),
                });
            }

            unique_ids(
                listener.routes.iter().map(|route| route.id.as_str()),
                "route",
            )?;
            for route in &listener.routes {
                validate_match(&route.id, &route.match_ast)?;
                match &route.action {
                    RouteAction::Forward { cluster_id, .. } => {
                        if !cluster_ids.contains(cluster_id.as_str()) {
                            return Err(ValidationError::MissingReference {
                                owner: format!("route `{}`", route.id),
                                kind: "cluster",
                                id: cluster_id.clone(),
                            });
                        }
                    }
                    RouteAction::Redirect { status_code, .. }
                        if !(300..=399).contains(status_code) =>
                    {
                        return Err(ValidationError::InvalidStatusCode {
                            route: route.id.clone(),
                            status: *status_code,
                        });
                    }
                    RouteAction::DirectResponse { status_code, .. }
                        if !(100..=599).contains(status_code) =>
                    {
                        return Err(ValidationError::InvalidStatusCode {
                            route: route.id.clone(),
                            status: *status_code,
                        });
                    }
                    _ => {}
                }
                for filter_id in &route.filter_ids {
                    if !filter_ids.contains(filter_id.as_str()) {
                        return Err(ValidationError::MissingReference {
                            owner: format!("route `{}`", route.id),
                            kind: "filter",
                            id: filter_id.clone(),
                        });
                    }
                }
            }
        }

        Ok(())
    }
}

fn validate_match(route_id: &str, expression: &MatchAST) -> Result<(), ValidationError> {
    match expression {
        MatchAST::Any => Ok(()),
        MatchAST::Host { value }
        | MatchAST::PathExact { value }
        | MatchAST::PathPrefix { value }
        | MatchAST::Method { value } => require_non_empty("match.value", value),
        MatchAST::Header { name, .. } | MatchAST::Query { name, .. } => {
            require_non_empty("match.name", name)
        }
        MatchAST::And { expressions } | MatchAST::Or { expressions } => {
            if expressions.is_empty() {
                return Err(ValidationError::EmptyCompoundMatch {
                    route: route_id.to_owned(),
                });
            }
            for expression in expressions {
                validate_match(route_id, expression)?;
            }
            Ok(())
        }
        MatchAST::Not { expression } => validate_match(route_id, expression),
    }
}

fn valid_tls_domain(domain: &str) -> bool {
    if domain.is_empty() || domain.trim() != domain {
        return false;
    }

    let host = domain.strip_prefix("*.").unwrap_or(domain);
    if host.is_empty() || host.contains('*') || host.starts_with('.') || host.ends_with('.') {
        return false;
    }

    host.split('.').all(|label| {
        !label.is_empty()
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
    })
}

fn require_non_empty(field: &'static str, value: &str) -> Result<(), ValidationError> {
    if value.trim().is_empty() {
        Err(ValidationError::EmptyField { field })
    } else {
        Ok(())
    }
}

fn unique_ids<'a>(
    ids: impl Iterator<Item = &'a str>,
    kind: &'static str,
) -> Result<std::collections::BTreeSet<&'a str>, ValidationError> {
    let mut seen = std::collections::BTreeSet::new();
    for id in ids {
        require_non_empty("id", id)?;
        if !seen.insert(id) {
            return Err(ValidationError::DuplicateId {
                kind,
                id: id.to_owned(),
            });
        }
    }
    Ok(seen)
}

/// Error returned while merging partial IR snapshots.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum MergeError {
    /// A source did not identify itself.
    #[error("partial IR source must not be empty")]
    EmptySource,
    /// A source did not provide a version.
    #[error("partial IR version for source `{source_name}` must not be empty")]
    EmptyVersion {
        /// Offending source.
        source_name: String,
    },
    /// Two providers define incompatible immutable listener properties.
    #[error("listener `{listener}` has conflicting address or protocol definitions")]
    ListenerConflict {
        /// Conflicting listener ID.
        listener: String,
    },
    /// The merged result is invalid.
    #[error(transparent)]
    Invalid(#[from] ValidationError),
}

/// Deterministic merger for provider snapshots.
pub struct Merger;

impl Merger {
    /// Merges snapshots from left to right.
    ///
    /// Providers may contribute different routes to the same listener; those
    /// routes and TLS references are merged. Other resources are namespaced as
    /// `id@provider` unless the ID is already fully qualified. Validation runs
    /// on the merged result before it is returned.
    pub fn merge(parts: &[PartialIR]) -> Result<CompiledIR, MergeError> {
        let mut listeners = BTreeMap::new();
        let mut clusters = BTreeMap::new();
        let mut filters = BTreeMap::new();
        let mut tls_bundles = BTreeMap::new();
        let mut secrets = BTreeMap::new();
        let mut metadata = Metadata::default();
        let mut versions = Vec::with_capacity(parts.len());

        for part in parts {
            require_non_empty("partial_ir.source", &part.source)
                .map_err(|_| MergeError::EmptySource)?;
            require_non_empty("partial_ir.version", &part.version).map_err(|_| {
                MergeError::EmptyVersion {
                    source_name: part.source.clone(),
                }
            })?;

            versions.push(format!("{}:{}", part.source, part.version));
            for listener in &part.listeners {
                merge_listener(
                    &mut listeners,
                    listener_for_provider(listener, &part.source),
                )?;
            }
            for cluster in &part.clusters {
                let mut cluster = cluster.clone();
                cluster.id = scoped_resource_id(&cluster.id, &part.source);
                clusters.insert(cluster.id.clone(), cluster);
            }
            for filter in &part.filters {
                let mut filter = filter.clone();
                filter.id = scoped_resource_id(&filter.id, &part.source);
                filters.insert(filter.id.clone(), filter);
            }
            for (id, bundle) in &part.tls_bundles {
                tls_bundles.insert(scoped_resource_id(id, &part.source), bundle.clone());
            }
            for (id, secret) in &part.secrets {
                secrets.insert(scoped_resource_id(id, &part.source), secret.clone());
            }
            metadata.labels.extend(part.metadata.labels.clone());
            metadata
                .annotations
                .extend(part.metadata.annotations.clone());
            if let Some(source) = &part.metadata.source {
                metadata.source = Some(source.clone());
            }
            if let Some(generation) = &part.metadata.generation {
                metadata.generation = Some(generation.clone());
            }
        }

        metadata.name = "compiled".to_owned();
        let compiled = CompiledIR {
            version: versions.join(","),
            listeners: listeners.into_values().collect(),
            clusters: clusters.into_values().collect(),
            filters: filters.into_values().collect(),
            tls_bundles,
            secrets,
            metadata,
        };
        compiled.validate()?;
        Ok(compiled)
    }
}

fn scoped_resource_id(id: &str, provider: &str) -> String {
    if id.contains('@') {
        id.to_owned()
    } else {
        format!("{id}@{provider}")
    }
}

fn listener_for_provider(listener: &Listener, provider: &str) -> Listener {
    let mut listener = listener.clone();
    listener.tls_bundle_ids = listener
        .tls_bundle_ids
        .iter()
        .map(|id| scoped_resource_id(id, provider))
        .collect();
    dedup_strings(&mut listener.tls_bundle_ids);

    for route in &mut listener.routes {
        route.id = scoped_resource_id(&route.id, provider);
        route.filter_ids = route
            .filter_ids
            .iter()
            .map(|id| scoped_resource_id(id, provider))
            .collect();
        dedup_strings(&mut route.filter_ids);
        if let RouteAction::Forward { cluster_id, .. } = &mut route.action {
            *cluster_id = scoped_resource_id(cluster_id, provider);
        }
    }
    listener
}

fn dedup_strings(values: &mut Vec<String>) {
    let mut seen = std::collections::BTreeSet::new();
    values.retain(|value| seen.insert(value.clone()));
}

fn merge_listener(
    listeners: &mut BTreeMap<String, Listener>,
    listener: Listener,
) -> Result<(), MergeError> {
    let listener_id = listener.id.clone();
    let Some(existing) = listeners.get_mut(&listener_id) else {
        listeners.insert(listener_id, listener);
        return Ok(());
    };

    if existing.address != listener.address || existing.protocol != listener.protocol {
        return Err(MergeError::ListenerConflict {
            listener: listener_id,
        });
    }

    for tls_bundle_id in listener.tls_bundle_ids {
        if !existing.tls_bundle_ids.contains(&tls_bundle_id) {
            existing.tls_bundle_ids.push(tls_bundle_id);
        }
    }
    for route in listener.routes {
        if let Some(index) = existing
            .routes
            .iter()
            .position(|existing_route| existing_route.id == route.id)
        {
            existing.routes[index] = route;
        } else {
            existing.routes.push(route);
        }
    }
    existing.metadata.labels.extend(listener.metadata.labels);
    existing
        .metadata
        .annotations
        .extend(listener.metadata.annotations);
    if existing.metadata.name.is_empty() {
        existing.metadata.name = listener.metadata.name;
    }
    if existing.metadata.generation.is_none() {
        existing.metadata.generation = listener.metadata.generation;
    }
    if existing.metadata.source.is_none() {
        existing.metadata.source = listener.metadata.source;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::convert::Infallible;

    use super::*;

    fn listener(id: &str) -> Listener {
        Listener {
            id: id.to_owned(),
            address: "127.0.0.1:8080".to_owned(),
            protocol: ListenerProtocol::Http,
            tls_bundle_ids: Vec::new(),
            routes: vec![Route {
                id: format!("{id}-route"),
                match_ast: MatchAST::PathPrefix {
                    value: "/".to_owned(),
                },
                action: RouteAction::DirectResponse {
                    status_code: 200,
                    headers: BTreeMap::new(),
                    body: SecretBytes::new(b"ok".to_vec()),
                },
                filter_ids: Vec::new(),
                metadata: Metadata::default(),
            }],
            metadata: Metadata::default(),
        }
    }

    fn partial(source: &str, listener: Listener) -> PartialIR {
        PartialIR {
            source: source.to_owned(),
            version: "1".to_owned(),
            listeners: vec![listener],
            ..PartialIR::default()
        }
    }

    struct StaticProvider(PartialIR);

    #[async_trait]
    impl ConfigProvider for StaticProvider {
        type Error = Infallible;

        fn id(&self) -> &str {
            &self.0.source
        }

        async fn load(&self) -> Result<ProviderUpdate, Self::Error> {
            Ok(ProviderUpdate::new(self.0.clone()))
        }

        async fn watch(
            &self,
            _tx: mpsc::Sender<ProviderUpdate>,
            _shutdown: watch::Receiver<bool>,
        ) -> Result<(), Self::Error> {
            Ok(())
        }
    }

    #[test]
    fn provider_update_has_a_single_identity_source() {
        let update = ProviderUpdate::new(partial("file", listener("web")));
        assert_eq!(update.source(), "file");
        assert_eq!(update.version(), "1");
        assert_eq!(StaticProvider(update.partial_ir.clone()).id(), "file");
    }

    #[test]
    fn merges_later_resources_by_id() {
        let compiled = Merger::merge(&[
            partial("old", listener("public")),
            partial("new", listener("public")),
        ])
        .expect("valid merge");

        assert_eq!(compiled.listeners.len(), 1);
        assert_eq!(compiled.listeners[0].routes.len(), 2);
        assert_eq!(
            compiled.listeners[0]
                .routes
                .iter()
                .map(|route| route.id.as_str())
                .collect::<Vec<_>>(),
            ["public-route@old", "public-route@new"]
        );
        assert_eq!(compiled.version, "old:1,new:1");
        compiled.validate().expect("valid compiled IR");
    }

    #[test]
    fn merges_routes_from_different_providers_into_one_listener() {
        let docker = PartialIR {
            source: "docker".to_owned(),
            version: "4".to_owned(),
            listeners: vec![listener("web")],
            ..PartialIR::default()
        };
        let file = PartialIR {
            source: "file".to_owned(),
            version: "9".to_owned(),
            listeners: vec![listener("web")],
            ..PartialIR::default()
        };

        let compiled = Merger::merge(&[docker, file]).expect("valid merge");
        let listener = &compiled.listeners[0];

        assert_eq!(compiled.listeners.len(), 1);
        assert_eq!(listener.routes.len(), 2);
        assert_eq!(listener.routes[0].id, "web-route@docker");
        assert_eq!(listener.routes[1].id, "web-route@file");
    }

    #[test]
    fn isolates_cluster_and_filter_ids_by_provider() {
        let mut docker = partial("docker", listener("web"));
        docker.listeners[0].routes[0].action = RouteAction::Forward {
            cluster_id: "api".to_owned(),
            rewrite_path: None,
        };
        docker.listeners[0].routes[0].filter_ids = vec!["auth".to_owned()];
        docker.clusters = vec![Cluster {
            id: "api".to_owned(),
            endpoints: vec![Endpoint {
                address: "10.0.0.1:8080".to_owned(),
                weight: 1,
            }],
            protocol: ClusterProtocol::Http1,
            load_balancing: LoadBalancingPolicy::RoundRobin,
            connect_timeout_ms: None,
            metadata: Metadata::default(),
        }];
        docker.filters = vec![Filter {
            id: "auth".to_owned(),
            kind: "auth".to_owned(),
            failure_mode: FailureMode::Reject,
            config: BTreeMap::new(),
            metadata: Metadata::default(),
        }];

        let mut file = docker.clone();
        file.source = "file".to_owned();
        file.version = "2".to_owned();
        file.clusters[0].endpoints[0].address = "10.0.0.2:8080".to_owned();

        let compiled = Merger::merge(&[docker, file]).expect("valid merge");
        assert_eq!(
            compiled
                .clusters
                .iter()
                .map(|cluster| cluster.id.as_str())
                .collect::<Vec<_>>(),
            ["api@docker", "api@file"]
        );
        assert_eq!(
            compiled
                .filters
                .iter()
                .map(|filter| filter.id.as_str())
                .collect::<Vec<_>>(),
            ["auth@docker", "auth@file"]
        );
        assert!(compiled.listeners[0].routes.iter().any(|route| matches!(
            &route.action,
            RouteAction::Forward { cluster_id, .. } if cluster_id == "api@docker"
        )));
        assert!(compiled.listeners[0].routes.iter().any(|route| matches!(
            &route.action,
            RouteAction::Forward { cluster_id, .. } if cluster_id == "api@file"
        )));
    }

    #[test]
    fn validates_wildcard_sni_bundles_and_global_https_lookup() {
        let compiled = CompiledIR {
            version: "1".to_owned(),
            listeners: vec![Listener {
                id: "https".to_owned(),
                address: "0.0.0.0:443".to_owned(),
                protocol: ListenerProtocol::Https,
                tls_bundle_ids: Vec::new(),
                routes: Vec::new(),
                metadata: Metadata::default(),
            }],
            tls_bundles: BTreeMap::from([(
                "wildcard".to_owned(),
                TlsBundle {
                    certificate_chain: SecretBytes::new(b"cert".to_vec()),
                    private_key: SecretBytes::new(b"key".to_vec()),
                    ca_bundle: None,
                    domains: vec!["*.example.com".to_owned()],
                    is_default: true,
                },
            )]),
            ..CompiledIR::default()
        };

        compiled.validate().expect("valid SNI configuration");
    }

    #[test]
    fn rejects_missing_cluster_reference() {
        let mut entry = listener("public");
        entry.routes[0].action = RouteAction::Forward {
            cluster_id: "missing".to_owned(),
            rewrite_path: None,
        };
        let compiled = CompiledIR {
            version: "1".to_owned(),
            listeners: vec![entry],
            ..CompiledIR::default()
        };

        assert!(matches!(
            compiled.validate(),
            Err(ValidationError::MissingReference { .. })
        ));
    }
}
