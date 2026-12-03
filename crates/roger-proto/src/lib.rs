//! Protobuf and gRPC bindings for Roger configuration synchronization.

use std::{collections::BTreeMap, fmt::Write};

use roger_ir::{
    Cluster, ClusterProtocol, CompiledIR, Endpoint, FailureMode, Filter, Listener,
    ListenerProtocol, LoadBalancingPolicy, MatchAST, Metadata, Route, RouteAction, SecretBytes,
    TlsBundle, ValidationError,
};
use sha2::{Digest, Sha256};
use thiserror::Error;

/// Generated Protobuf and tonic types.
pub mod proto {
    #![allow(clippy::large_enum_variant, clippy::result_large_err)]

    tonic::include_proto!("roger.sync.v1");
}

#[cfg(feature = "client")]
pub use proto::config_sync_client::ConfigSyncClient;
#[cfg(feature = "server")]
pub use proto::config_sync_server::ConfigSyncServer;
pub use proto::{
    Cluster as ProtoCluster, CompiledIr as ProtoCompiledIr, Endpoint as ProtoEndpoint,
    Filter as ProtoFilter, Listener as ProtoListener, MatchAst as ProtoMatchAst,
    Metadata as ProtoMetadata, Nack, Route as ProtoRoute, RouteAction as ProtoRouteAction,
    Snapshot, SyncError, SyncRequest, SyncResponse, TlsBundle as ProtoTlsBundle,
};

/// Computes a stable SHA-256 digest over the canonical JSON representation.
///
/// `serde_json` emits struct fields in declaration order and `BTreeMap` keys in
/// sorted order, so equal IR values always produce the same digest.
pub fn compute_hash(ir: &CompiledIR) -> String {
    let canonical = serde_json::to_vec(ir).expect("CompiledIR must always serialize");
    let digest = Sha256::digest(canonical);
    let mut encoded = String::with_capacity(digest.len() * 2);
    for byte in digest {
        write!(&mut encoded, "{byte:02x}").expect("writing to String cannot fail");
    }
    encoded
}

/// Converts an IR value into its wire representation.
pub fn compiled_ir_to_proto(ir: &CompiledIR) -> ProtoCompiledIr {
    ProtoCompiledIr {
        version: ir.version.clone(),
        listeners: ir.listeners.iter().map(listener_to_proto).collect(),
        clusters: ir.clusters.iter().map(cluster_to_proto).collect(),
        filters: ir.filters.iter().map(filter_to_proto).collect(),
        tls_bundles: ir
            .tls_bundles
            .iter()
            .map(|(id, bundle)| (id.clone(), tls_bundle_to_proto(bundle)))
            .collect(),
        secrets: ir
            .secrets
            .iter()
            .map(|(id, secret)| (id.clone(), secret.as_bytes().to_vec()))
            .collect(),
        metadata: Some(metadata_to_proto(&ir.metadata)),
    }
}

/// Converts a wire value into a validated IR value.
pub fn compiled_ir_from_proto(value: ProtoCompiledIr) -> Result<CompiledIR, ConversionError> {
    let ir = CompiledIR {
        version: value.version,
        listeners: value
            .listeners
            .into_iter()
            .map(listener_from_proto)
            .collect::<Result<_, _>>()?,
        clusters: value
            .clusters
            .into_iter()
            .map(cluster_from_proto)
            .collect::<Result<_, _>>()?,
        filters: value
            .filters
            .into_iter()
            .map(filter_from_proto)
            .collect::<Result<_, _>>()?,
        tls_bundles: value
            .tls_bundles
            .into_iter()
            .map(|(id, bundle)| Ok((id, tls_bundle_from_proto(bundle))))
            .collect::<Result<BTreeMap<_, _>, ConversionError>>()?,
        secrets: value
            .secrets
            .into_iter()
            .map(|(id, secret)| (id, SecretBytes::new(secret)))
            .collect(),
        metadata: metadata_from_proto(value.metadata),
    };
    ir.validate()?;
    Ok(ir)
}

/// Error raised while converting Protobuf values to Roger IR.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ConversionError {
    /// A generated enum contained an unknown discriminant.
    #[error("unknown {kind} enum value {value}")]
    UnknownEnum {
        /// Enum name.
        kind: &'static str,
        /// Invalid discriminant.
        value: i32,
    },
    /// A required oneof or optional field was absent.
    #[error("required protobuf field `{field}` is missing")]
    MissingField {
        /// Missing field.
        field: &'static str,
    },
    /// A numeric wire value does not fit the IR type.
    #[error("{field} value {value} is out of range")]
    IntegerOutOfRange {
        /// Field name.
        field: &'static str,
        /// Invalid value.
        value: u64,
    },
    /// The converted IR failed validation.
    #[error(transparent)]
    Validation(#[from] ValidationError),
}

fn metadata_to_proto(metadata: &Metadata) -> ProtoMetadata {
    ProtoMetadata {
        name: metadata.name.clone(),
        generation: metadata.generation.clone(),
        source: metadata.source.clone(),
        labels: metadata.labels.clone().into_iter().collect(),
        annotations: metadata.annotations.clone().into_iter().collect(),
    }
}

fn metadata_from_proto(metadata: Option<ProtoMetadata>) -> Metadata {
    let metadata = metadata.unwrap_or_default();
    Metadata {
        name: metadata.name,
        generation: metadata.generation,
        source: metadata.source,
        labels: metadata.labels.into_iter().collect(),
        annotations: metadata.annotations.into_iter().collect(),
    }
}

fn tls_bundle_to_proto(bundle: &TlsBundle) -> ProtoTlsBundle {
    ProtoTlsBundle {
        certificate_chain: bundle.certificate_chain.as_bytes().to_vec(),
        private_key: bundle.private_key.as_bytes().to_vec(),
        ca_bundle: bundle
            .ca_bundle
            .as_ref()
            .map(|bundle| bundle.as_bytes().to_vec()),
        domains: bundle.domains.clone(),
        is_default: bundle.is_default,
    }
}

fn tls_bundle_from_proto(bundle: ProtoTlsBundle) -> TlsBundle {
    TlsBundle {
        certificate_chain: SecretBytes::new(bundle.certificate_chain),
        private_key: SecretBytes::new(bundle.private_key),
        ca_bundle: bundle.ca_bundle.map(SecretBytes::new),
        domains: bundle.domains,
        is_default: bundle.is_default,
    }
}

fn listener_to_proto(listener: &Listener) -> ProtoListener {
    ProtoListener {
        id: listener.id.clone(),
        address: listener.address.clone(),
        protocol: listener_protocol_to_proto(listener.protocol) as i32,
        tls_bundle_ids: listener.tls_bundle_ids.clone(),
        routes: listener.routes.iter().map(route_to_proto).collect(),
        metadata: Some(metadata_to_proto(&listener.metadata)),
    }
}

fn listener_from_proto(value: ProtoListener) -> Result<Listener, ConversionError> {
    Ok(Listener {
        id: value.id,
        address: value.address,
        protocol: listener_protocol_from_proto(value.protocol)?,
        tls_bundle_ids: value.tls_bundle_ids,
        routes: value
            .routes
            .into_iter()
            .map(route_from_proto)
            .collect::<Result<_, _>>()?,
        metadata: metadata_from_proto(value.metadata),
    })
}

fn route_to_proto(route: &Route) -> ProtoRoute {
    ProtoRoute {
        id: route.id.clone(),
        match_ast: Some(match_to_proto(&route.match_ast)),
        action: Some(route_action_to_proto(&route.action)),
        filter_ids: route.filter_ids.clone(),
        metadata: Some(metadata_to_proto(&route.metadata)),
    }
}

fn route_from_proto(value: ProtoRoute) -> Result<Route, ConversionError> {
    Ok(Route {
        id: value.id,
        match_ast: match_from_proto(required(value.match_ast, "route.match_ast")?)?,
        action: route_action_from_proto(required(value.action, "route.action")?)?,
        filter_ids: value.filter_ids,
        metadata: metadata_from_proto(value.metadata),
    })
}

fn match_to_proto(expression: &MatchAST) -> ProtoMatchAst {
    use proto::match_ast::Kind;

    let mut message = ProtoMatchAst::default();
    match expression {
        MatchAST::Any => message.kind = Kind::Any as i32,
        MatchAST::Host { value } => {
            message.kind = Kind::Host as i32;
            message.value = Some(value.clone());
        }
        MatchAST::PathExact { value } => {
            message.kind = Kind::PathExact as i32;
            message.value = Some(value.clone());
        }
        MatchAST::PathPrefix { value } => {
            message.kind = Kind::PathPrefix as i32;
            message.value = Some(value.clone());
        }
        MatchAST::Method { value } => {
            message.kind = Kind::Method as i32;
            message.value = Some(value.clone());
        }
        MatchAST::Header { name, value } => {
            message.kind = Kind::Header as i32;
            message.name = Some(name.clone());
            message.value = value.clone();
        }
        MatchAST::Query { name, value } => {
            message.kind = Kind::Query as i32;
            message.name = Some(name.clone());
            message.value = value.clone();
        }
        MatchAST::And { expressions } => {
            message.kind = Kind::And as i32;
            message.expressions = expressions.iter().map(match_to_proto).collect();
        }
        MatchAST::Or { expressions } => {
            message.kind = Kind::Or as i32;
            message.expressions = expressions.iter().map(match_to_proto).collect();
        }
        MatchAST::Not { expression } => {
            message.kind = Kind::Not as i32;
            message.expression = Some(Box::new(match_to_proto(expression)));
        }
    }
    message
}

fn match_from_proto(value: ProtoMatchAst) -> Result<MatchAST, ConversionError> {
    use proto::match_ast::Kind;

    let kind = Kind::try_from(value.kind).map_err(|error| ConversionError::UnknownEnum {
        kind: "MatchAST.Kind",
        value: error.0,
    })?;
    Ok(match kind {
        Kind::Unspecified => {
            return Err(ConversionError::UnknownEnum {
                kind: "MatchAST.Kind",
                value: value.kind,
            });
        }
        Kind::Any => MatchAST::Any,
        Kind::Host => MatchAST::Host {
            value: required(value.value, "match.value")?,
        },
        Kind::PathExact => MatchAST::PathExact {
            value: required(value.value, "match.value")?,
        },
        Kind::PathPrefix => MatchAST::PathPrefix {
            value: required(value.value, "match.value")?,
        },
        Kind::Method => MatchAST::Method {
            value: required(value.value, "match.value")?,
        },
        Kind::Header => MatchAST::Header {
            name: required(value.name, "match.name")?,
            value: value.value,
        },
        Kind::Query => MatchAST::Query {
            name: required(value.name, "match.name")?,
            value: value.value,
        },
        Kind::And => MatchAST::And {
            expressions: value
                .expressions
                .into_iter()
                .map(match_from_proto)
                .collect::<Result<_, _>>()?,
        },
        Kind::Or => MatchAST::Or {
            expressions: value
                .expressions
                .into_iter()
                .map(match_from_proto)
                .collect::<Result<_, _>>()?,
        },
        Kind::Not => MatchAST::Not {
            expression: Box::new(match_from_proto(*required(
                value.expression,
                "match.expression",
            )?)?),
        },
    })
}

fn route_action_to_proto(action: &RouteAction) -> ProtoRouteAction {
    use proto::route_action::Kind;

    let mut message = ProtoRouteAction::default();
    match action {
        RouteAction::Forward {
            cluster_id,
            rewrite_path,
        } => {
            message.kind = Kind::Forward as i32;
            message.cluster_id = Some(cluster_id.clone());
            message.rewrite_path = rewrite_path.clone();
        }
        RouteAction::Redirect {
            status_code,
            location,
        } => {
            message.kind = Kind::Redirect as i32;
            message.status_code = Some(u32::from(*status_code));
            message.location = Some(location.clone());
        }
        RouteAction::DirectResponse {
            status_code,
            headers,
            body,
        } => {
            message.kind = Kind::DirectResponse as i32;
            message.status_code = Some(u32::from(*status_code));
            message.headers = headers.clone().into_iter().collect();
            message.body = Some(body.as_bytes().to_vec());
        }
    }
    message
}

fn route_action_from_proto(value: ProtoRouteAction) -> Result<RouteAction, ConversionError> {
    use proto::route_action::Kind;

    let kind = Kind::try_from(value.kind).map_err(|error| ConversionError::UnknownEnum {
        kind: "RouteAction.Kind",
        value: error.0,
    })?;
    Ok(match kind {
        Kind::Unspecified => {
            return Err(ConversionError::UnknownEnum {
                kind: "RouteAction.Kind",
                value: value.kind,
            });
        }
        Kind::Forward => RouteAction::Forward {
            cluster_id: required(value.cluster_id, "route_action.cluster_id")?,
            rewrite_path: value.rewrite_path,
        },
        Kind::Redirect => RouteAction::Redirect {
            status_code: u16_status(
                "route_action.status_code",
                required(value.status_code, "route_action.status_code")?,
            )?,
            location: required(value.location, "route_action.location")?,
        },
        Kind::DirectResponse => RouteAction::DirectResponse {
            status_code: u16_status(
                "route_action.status_code",
                required(value.status_code, "route_action.status_code")?,
            )?,
            headers: value.headers.into_iter().collect(),
            body: SecretBytes::new(value.body.unwrap_or_default()),
        },
    })
}

fn cluster_to_proto(cluster: &Cluster) -> ProtoCluster {
    ProtoCluster {
        id: cluster.id.clone(),
        endpoints: cluster
            .endpoints
            .iter()
            .map(|endpoint| ProtoEndpoint {
                address: endpoint.address.clone(),
                weight: endpoint.weight,
            })
            .collect(),
        protocol: cluster_protocol_to_proto(cluster.protocol) as i32,
        load_balancing: load_balancing_to_proto(cluster.load_balancing) as i32,
        connect_timeout_ms: cluster.connect_timeout_ms,
        metadata: Some(metadata_to_proto(&cluster.metadata)),
    }
}

fn cluster_from_proto(value: ProtoCluster) -> Result<Cluster, ConversionError> {
    Ok(Cluster {
        id: value.id,
        endpoints: value
            .endpoints
            .into_iter()
            .map(|endpoint| Endpoint {
                address: endpoint.address,
                weight: endpoint.weight,
            })
            .collect(),
        protocol: cluster_protocol_from_proto(value.protocol)?,
        load_balancing: load_balancing_from_proto(value.load_balancing)?,
        connect_timeout_ms: value.connect_timeout_ms,
        metadata: metadata_from_proto(value.metadata),
    })
}

fn filter_to_proto(filter: &Filter) -> ProtoFilter {
    ProtoFilter {
        id: filter.id.clone(),
        kind: filter.kind.clone(),
        failure_mode: failure_mode_to_proto(filter.failure_mode) as i32,
        config: filter.config.clone().into_iter().collect(),
        metadata: Some(metadata_to_proto(&filter.metadata)),
    }
}

fn filter_from_proto(value: ProtoFilter) -> Result<Filter, ConversionError> {
    Ok(Filter {
        id: value.id,
        kind: value.kind,
        failure_mode: failure_mode_from_proto(value.failure_mode)?,
        config: value.config.into_iter().collect(),
        metadata: metadata_from_proto(value.metadata),
    })
}

fn listener_protocol_to_proto(value: ListenerProtocol) -> proto::ListenerProtocol {
    match value {
        ListenerProtocol::Http => proto::ListenerProtocol::Http,
        ListenerProtocol::Https => proto::ListenerProtocol::Https,
        ListenerProtocol::Tcp => proto::ListenerProtocol::Tcp,
        ListenerProtocol::TcpTls => proto::ListenerProtocol::TcpTls,
    }
}

fn listener_protocol_from_proto(value: i32) -> Result<ListenerProtocol, ConversionError> {
    let value =
        proto::ListenerProtocol::try_from(value).map_err(|error| ConversionError::UnknownEnum {
            kind: "ListenerProtocol",
            value: error.0,
        })?;
    match value {
        proto::ListenerProtocol::Unspecified => Err(ConversionError::UnknownEnum {
            kind: "ListenerProtocol",
            value: 0,
        }),
        proto::ListenerProtocol::Http => Ok(ListenerProtocol::Http),
        proto::ListenerProtocol::Https => Ok(ListenerProtocol::Https),
        proto::ListenerProtocol::Tcp => Ok(ListenerProtocol::Tcp),
        proto::ListenerProtocol::TcpTls => Ok(ListenerProtocol::TcpTls),
    }
}

fn cluster_protocol_to_proto(value: ClusterProtocol) -> proto::ClusterProtocol {
    match value {
        ClusterProtocol::Http1 => proto::ClusterProtocol::Http1,
        ClusterProtocol::Http2 => proto::ClusterProtocol::Http2,
        ClusterProtocol::Grpc => proto::ClusterProtocol::Grpc,
        ClusterProtocol::Tcp => proto::ClusterProtocol::Tcp,
    }
}

fn cluster_protocol_from_proto(value: i32) -> Result<ClusterProtocol, ConversionError> {
    let value =
        proto::ClusterProtocol::try_from(value).map_err(|error| ConversionError::UnknownEnum {
            kind: "ClusterProtocol",
            value: error.0,
        })?;
    match value {
        proto::ClusterProtocol::Unspecified => Err(ConversionError::UnknownEnum {
            kind: "ClusterProtocol",
            value: 0,
        }),
        proto::ClusterProtocol::Http1 => Ok(ClusterProtocol::Http1),
        proto::ClusterProtocol::Http2 => Ok(ClusterProtocol::Http2),
        proto::ClusterProtocol::Grpc => Ok(ClusterProtocol::Grpc),
        proto::ClusterProtocol::Tcp => Ok(ClusterProtocol::Tcp),
    }
}

fn load_balancing_to_proto(value: LoadBalancingPolicy) -> proto::LoadBalancingPolicy {
    match value {
        LoadBalancingPolicy::RoundRobin => proto::LoadBalancingPolicy::RoundRobin,
        LoadBalancingPolicy::LeastConnections => proto::LoadBalancingPolicy::LeastConnections,
        LoadBalancingPolicy::Random => proto::LoadBalancingPolicy::Random,
    }
}

fn load_balancing_from_proto(value: i32) -> Result<LoadBalancingPolicy, ConversionError> {
    let value = proto::LoadBalancingPolicy::try_from(value).map_err(|error| {
        ConversionError::UnknownEnum {
            kind: "LoadBalancingPolicy",
            value: error.0,
        }
    })?;
    match value {
        proto::LoadBalancingPolicy::Unspecified => Err(ConversionError::UnknownEnum {
            kind: "LoadBalancingPolicy",
            value: 0,
        }),
        proto::LoadBalancingPolicy::RoundRobin => Ok(LoadBalancingPolicy::RoundRobin),
        proto::LoadBalancingPolicy::LeastConnections => Ok(LoadBalancingPolicy::LeastConnections),
        proto::LoadBalancingPolicy::Random => Ok(LoadBalancingPolicy::Random),
    }
}

fn failure_mode_to_proto(value: FailureMode) -> proto::FailureMode {
    match value {
        FailureMode::Reject => proto::FailureMode::Reject,
        FailureMode::Bypass => proto::FailureMode::Bypass,
    }
}

fn failure_mode_from_proto(value: i32) -> Result<FailureMode, ConversionError> {
    let value =
        proto::FailureMode::try_from(value).map_err(|error| ConversionError::UnknownEnum {
            kind: "FailureMode",
            value: error.0,
        })?;
    match value {
        proto::FailureMode::Unspecified => Err(ConversionError::UnknownEnum {
            kind: "FailureMode",
            value: 0,
        }),
        proto::FailureMode::Reject => Ok(FailureMode::Reject),
        proto::FailureMode::Bypass => Ok(FailureMode::Bypass),
    }
}

fn u16_status(field: &'static str, value: u32) -> Result<u16, ConversionError> {
    u16::try_from(value).map_err(|_| ConversionError::IntegerOutOfRange {
        field,
        value: u64::from(value),
    })
}

fn required<T>(value: Option<T>, field: &'static str) -> Result<T, ConversionError> {
    value.ok_or(ConversionError::MissingField { field })
}

#[cfg(test)]
mod tests {
    use prost::Message;

    use super::*;

    fn sample_ir() -> CompiledIR {
        CompiledIR {
            version: "v1".to_owned(),
            listeners: vec![Listener {
                id: "public".to_owned(),
                address: "0.0.0.0:443".to_owned(),
                protocol: ListenerProtocol::Https,
                tls_bundle_ids: vec!["public-cert".to_owned()],
                routes: vec![Route {
                    id: "api".to_owned(),
                    match_ast: MatchAST::And {
                        expressions: vec![
                            MatchAST::Host {
                                value: "api.example.com".to_owned(),
                            },
                            MatchAST::PathPrefix {
                                value: "/v1".to_owned(),
                            },
                        ],
                    },
                    action: RouteAction::Forward {
                        cluster_id: "api-upstream".to_owned(),
                        rewrite_path: Some("/".to_owned()),
                    },
                    filter_ids: vec!["request-id".to_owned()],
                    metadata: Metadata::default(),
                }],
                metadata: Metadata::default(),
            }],
            clusters: vec![Cluster {
                id: "api-upstream".to_owned(),
                endpoints: vec![Endpoint {
                    address: "10.0.0.10:8080".to_owned(),
                    weight: 1,
                }],
                protocol: ClusterProtocol::Http1,
                load_balancing: LoadBalancingPolicy::RoundRobin,
                connect_timeout_ms: Some(5_000),
                metadata: Metadata::default(),
            }],
            filters: vec![Filter {
                id: "request-id".to_owned(),
                kind: "header".to_owned(),
                failure_mode: FailureMode::Reject,
                config: BTreeMap::from([("header".to_owned(), "x-request-id".to_owned())]),
                metadata: Metadata::default(),
            }],
            tls_bundles: BTreeMap::from([(
                "public-cert".to_owned(),
                TlsBundle {
                    certificate_chain: SecretBytes::new(b"cert".to_vec()),
                    private_key: SecretBytes::new(b"key".to_vec()),
                    ca_bundle: None,
                    domains: vec!["api.example.com".to_owned()],
                    is_default: true,
                },
            )]),
            secrets: BTreeMap::from([("token".to_owned(), SecretBytes::new(b"secret".to_vec()))]),
            metadata: Metadata {
                name: "sample".to_owned(),
                generation: Some("7".to_owned()),
                source: Some("test".to_owned()),
                labels: BTreeMap::from([("env".to_owned(), "test".to_owned())]),
                annotations: BTreeMap::new(),
            },
        }
    }

    #[test]
    fn compiled_ir_round_trips_through_protobuf() {
        let ir = sample_ir();
        let wire = compiled_ir_to_proto(&ir);
        let decoded =
            ProtoCompiledIr::decode(wire.encode_to_vec().as_slice()).expect("protobuf must decode");
        let round_trip = compiled_ir_from_proto(decoded).expect("wire IR must validate");

        assert_eq!(round_trip, ir);
    }

    #[test]
    fn nack_round_trips_through_sync_request() {
        let request = SyncRequest {
            payload: Some(proto::sync_request::Payload::Nack(Nack {
                snapshot_hash: "abc123".to_owned(),
                error_message: "failed to apply snapshot".to_owned(),
            })),
        };

        let encoded = request.encode_to_vec();
        let decoded = SyncRequest::decode(encoded.as_slice()).expect("request must decode");
        assert_eq!(decoded, request);
    }

    #[test]
    fn hash_is_stable_and_content_sensitive() {
        let first = sample_ir();
        let mut second = first.clone();
        assert_eq!(compute_hash(&first), compute_hash(&second));

        second.version = "v2".to_owned();
        assert_ne!(compute_hash(&first), compute_hash(&second));
        assert_eq!(compute_hash(&first).len(), 64);
    }
}
