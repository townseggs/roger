//! Roger control plane: provider aggregation, configuration sync, and admin APIs.

mod admin;
mod aggregator;
mod sync;
mod transport;

pub use admin::{admin_router, serve_admin};
pub use aggregator::{
    Aggregator, AggregatorConfig, AggregatorError, CompiledSnapshot, ErasedConfigProvider,
    ProviderRef,
};
pub use roger_ir::CompiledIR;
pub use roger_proto::{
    ConfigSyncClient, ConfigSyncServer, Nack, ProtoCompiledIr, Snapshot, SyncRequest, SyncResponse,
};
pub use sync::{AdminStatus, ClientStatus, SyncHub};
pub use transport::{ControlError, ListenEndpoint, serve_grpc, wait_for_shutdown, wait_for_true};
