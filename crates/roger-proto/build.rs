use std::{error::Error, path::PathBuf};

fn main() -> Result<(), Box<dyn Error>> {
    let manifest_dir = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR")?);
    let ProtoPaths {
        proto_root,
        sync_proto,
    } = ProtoPaths::new(&manifest_dir);

    println!("cargo:rerun-if-changed={}", sync_proto.display());
    println!("cargo:rerun-if-changed={}", proto_root.display());
    println!("cargo:rerun-if-env-changed=CARGO_FEATURE_CLIENT");
    println!("cargo:rerun-if-env-changed=CARGO_FEATURE_SERVER");

    tonic_build::configure()
        .build_client(std::env::var_os("CARGO_FEATURE_CLIENT").is_some())
        .build_server(std::env::var_os("CARGO_FEATURE_SERVER").is_some())
        .compile_protos(&[sync_proto], &[proto_root])?;

    Ok(())
}

struct ProtoPaths {
    proto_root: PathBuf,
    sync_proto: PathBuf,
}

impl ProtoPaths {
    fn new(manifest_dir: &std::path::Path) -> Self {
        let proto_root = manifest_dir.join("../../proto");
        let sync_proto = proto_root.join("roger/sync/v1/sync.proto");
        Self {
            proto_root,
            sync_proto,
        }
    }
}
