//! Errors exposed by the data plane.

use std::io;

use thiserror::Error;

/// An error raised while compiling a validated configuration snapshot.
#[derive(Debug, Error)]
pub enum BuildError {
    /// The snapshot requests a feature that this data plane does not implement.
    #[error("unsupported data-plane capability: {0}")]
    Unsupported(String),
    /// A listener or endpoint address could not be parsed or resolved.
    #[error("invalid address `{address}`: {source}")]
    Address {
        /// Address supplied by the snapshot.
        address: String,
        /// Underlying I/O error.
        source: io::Error,
    },
    /// A route pattern could not be compiled by `matchit`.
    #[error("invalid route `{route}`: {message}")]
    Route {
        /// Route ID.
        route: String,
        /// Route compiler diagnostic.
        message: String,
    },
    /// A TLS certificate, key, or CA bundle is malformed.
    #[error("TLS bundle `{bundle}` is invalid: {message}")]
    Tls {
        /// TLS bundle ID.
        bundle: String,
        /// TLS parser diagnostic.
        message: String,
    },
    /// A Pingora load balancer could not be initialized.
    #[error("cluster `{cluster}` load balancer failed: {message}")]
    LoadBalancer {
        /// Cluster ID.
        cluster: String,
        /// Load-balancer diagnostic.
        message: String,
    },
    /// The snapshot failed IR validation.
    #[error(transparent)]
    Validation(#[from] roger_ir::ValidationError),
}

/// Dynamic listener reconciliation failure.
#[derive(Debug, Error)]
pub enum ListenerError {
    /// The candidate configuration could not be compiled.
    #[error(transparent)]
    Build(#[from] BuildError),
    /// A listener port could not be bound.
    #[error("failed to bind listener `{listener}` on {address}: {source}")]
    Bind {
        /// Listener ID.
        listener: String,
        /// Requested socket address.
        address: std::net::SocketAddr,
        /// Underlying bind error.
        source: io::Error,
    },
    /// TLS listener setup failed.
    #[error("failed to set up TLS listener `{listener}`: {message}")]
    Tls {
        /// Listener ID.
        listener: String,
        /// TLS setup diagnostic.
        message: String,
    },
    /// Two listeners requested the same socket address.
    #[error("duplicate listener address `{address}`")]
    DuplicateAddress {
        /// Duplicated socket address.
        address: std::net::SocketAddr,
    },
}

/// Snapshot synchronization failure.
#[derive(Debug, Error)]
pub enum SyncError {
    /// The configured endpoint is not a supported URI.
    #[error("invalid config-sync endpoint `{endpoint}`: {message}")]
    InvalidEndpoint {
        /// Endpoint supplied by the caller.
        endpoint: String,
        /// Parser or connector diagnostic.
        message: String,
    },
    /// A tonic transport operation failed.
    #[error("config-sync transport failed: {0}")]
    Transport(#[from] tonic::transport::Error),
    /// A gRPC status was returned.
    #[error("config-sync RPC failed: {0}")]
    Status(Box<tonic::Status>),
    /// A snapshot could not be encoded or decoded.
    #[error("config-sync protobuf conversion failed: {0}")]
    Conversion(#[from] roger_proto::ConversionError),
    /// A snapshot failed data-plane compilation.
    #[error(transparent)]
    Build(#[from] BuildError),
    /// Dynamic listener reconciliation failed.
    #[error(transparent)]
    Listener(#[from] ListenerError),
    /// The cached snapshot failed IR validation.
    #[error(transparent)]
    Validation(#[from] roger_ir::ValidationError),
    /// The snapshot envelope and compiled IR disagree on the version.
    #[error("snapshot version `{snapshot}` does not match IR version `{ir}`")]
    VersionMismatch {
        /// Version carried by the snapshot envelope.
        snapshot: String,
        /// Version carried by the compiled IR.
        ir: String,
    },
    /// The snapshot digest does not match its compiled IR content.
    #[error("snapshot hash `{provided}` does not match computed hash `{computed}`")]
    HashMismatch {
        /// Digest supplied by the control plane.
        provided: String,
        /// Digest computed from the converted IR.
        computed: String,
    },
    /// The local snapshot cache could not be read or written.
    #[error("snapshot cache `{path}` failed: {source}")]
    Cache {
        /// Cache file path.
        path: String,
        /// Filesystem or serialization error.
        source: io::Error,
    },
    /// The active runtime state lock was poisoned by a panic.
    #[error("runtime state lock was poisoned")]
    LockPoisoned,
}

impl From<tonic::Status> for SyncError {
    fn from(status: tonic::Status) -> Self {
        Self::Status(Box::new(status))
    }
}

/// Failure to prepare or start the data plane.
#[derive(Debug, Error)]
pub enum DataPlaneError {
    /// The data plane could not read an initial configuration.
    #[error("no initial data-plane configuration is available: {0}")]
    NoInitialConfiguration(String),
    /// Pingora server setup failed.
    #[error("Pingora server setup failed: {0}")]
    Pingora(#[from] Box<pingora::Error>),
    /// A validated configuration could not be compiled.
    #[error(transparent)]
    Build(#[from] BuildError),
    /// Synchronization setup failed.
    #[error(transparent)]
    Sync(Box<SyncError>),
    /// A configured listener is unsupported or duplicated.
    #[error("invalid data-plane listener: {0}")]
    InvalidListener(String),
    /// A background worker thread failed to start or panicked.
    #[error("data-plane worker thread failed: {0}")]
    Thread(String),
}

impl From<SyncError> for DataPlaneError {
    fn from(error: SyncError) -> Self {
        Self::Sync(Box::new(error))
    }
}

pub(crate) fn cache_io(path: &std::path::Path, source: io::Error) -> SyncError {
    SyncError::Cache {
        path: path.display().to_string(),
        source,
    }
}
