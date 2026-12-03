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
    /// Optional TLS bundle ID.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_bundle_id: Option<String>,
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
    /// Provider identity.
    pub source: String,
    /// Provider-specific revision.
    pub revision: String,
    /// Partial configuration carried by this update.
    pub partial_ir: PartialIR,
}

impl ProviderUpdate {
    /// Creates a provider update.
    pub fn new(
        source: impl Into<String>,
        revision: impl Into<String>,
        partial_ir: PartialIR,
    ) -> Self {
        Self {
            source: source.into(),
            revision: revision.into(),
            partial_ir,
        }
    }
}

/// Interface implemented by all configuration providers.
#[async_trait]
pub trait ConfigProvider: Send + Sync {
    /// Provider-specific operational error.
    type Error: Error + Send + Sync + 'static;

    /// Loads the current complete snapshot from this provider.
    async fn load(&self) -> Result<ProviderUpdate, Self::Error>;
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
            if let Some(bundle_id) = listener.tls_bundle_id.as_deref() {
                if !self.tls_bundles.contains_key(bundle_id) {
                    return Err(ValidationError::MissingReference {
                        owner: format!("listener `{}`", listener.id),
                        kind: "TLS bundle",
                        id: bundle_id.to_owned(),
                    });
                }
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
    /// The merged result is invalid.
    #[error(transparent)]
    Invalid(#[from] ValidationError),
}

/// Deterministic merger for provider snapshots.
pub struct Merger;

impl Merger {
    /// Merges snapshots from left to right.
    ///
    /// Resources with the same ID are replaced by later snapshots. Validation
    /// runs on the merged result before it is returned.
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
                listeners.insert(listener.id.clone(), listener.clone());
            }
            for cluster in &part.clusters {
                clusters.insert(cluster.id.clone(), cluster.clone());
            }
            for filter in &part.filters {
                filters.insert(filter.id.clone(), filter.clone());
            }
            tls_bundles.extend(part.tls_bundles.clone());
            secrets.extend(part.secrets.clone());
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

#[cfg(test)]
mod tests {
    use super::*;

    fn listener(id: &str) -> Listener {
        Listener {
            id: id.to_owned(),
            address: "127.0.0.1:8080".to_owned(),
            protocol: ListenerProtocol::Http,
            tls_bundle_id: None,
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

    #[test]
    fn merges_later_resources_by_id() {
        let compiled = Merger::merge(&[
            partial("old", listener("public")),
            partial("new", listener("public")),
        ])
        .expect("valid merge");

        assert_eq!(compiled.listeners.len(), 1);
        assert_eq!(compiled.version, "old:1,new:1");
        compiled.validate().expect("valid compiled IR");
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
