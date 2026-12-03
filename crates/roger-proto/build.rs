use std::{error::Error, path::PathBuf};

fn main() -> Result<(), Box<dyn Error>> {
    let manifest_dir = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR")?);
    let ProtoPaths {
        proto_root,
        sync_proto,
    } = ProtoPaths::new(&manifest_dir);

    println!("cargo:rerun-if-changed={}", sync_proto.display());
    println!("cargo:rerun-if-changed={}", proto_root.display());

    tonic_build::configure()
        .build_client(true)
        .build_server(true)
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
