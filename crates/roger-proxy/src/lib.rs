//! Pingora-based data plane for Roger.
//!
//! The crate keeps configuration application transactional: a new snapshot is
//! fully converted, capability-checked, and compiled before it is published
//! through an [`arc_swap::ArcSwap`]. Failed snapshots never replace the active
//! generation.

mod error;
mod listeners;
mod matcher;
mod proxy;
mod runtime;
mod service;
mod sync;
mod tls;

pub use error::{BuildError, DataPlaneError, ListenerError, SyncError};
pub use listeners::DynamicListenerManager;
pub use matcher::{MatchRequest, Matcher};
pub use proxy::{AccessLogConfig, AccessLogFormat, DynamicProxy, RequestContext};
pub use roger_ir::CompiledIR;
pub use roger_proto as proto;
pub use runtime::{
    BuildOutcome, CachedSnapshot, ClusterRuntime, ListenerRuntime, ProxyRuntime, RuntimeState,
    build_runtime_state,
};
pub use service::{
    DataPlane, DataPlaneConfig, DataPlaneHandle, PingoraEngineConfig, PreparedDataPlane,
    StaticListenerConfig,
};
pub use sync::{ConfigSyncConfig, ConfigSyncer};
pub use tls::{DynamicTls, PreparsedCertificate, SniIndex};
