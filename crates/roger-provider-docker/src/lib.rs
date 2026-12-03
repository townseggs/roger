//! Docker-backed configuration provider.
//!
//! The public implementation will be added by the provider workstream. This
//! crate intentionally exists now so downstream crates can depend on its path.

pub use roger_ir::{ConfigProvider, PartialIR, ProviderUpdate};
