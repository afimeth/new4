// Compiles ../../proto with tonic-prost-build. Needs `protoc` on PATH (or PROTOC set).
use std::path::PathBuf;

const PROTOS: &[&str] = &[
    "new4/common/v1/node.proto",
    "new4/common/v1/refusal.proto",
    "new4/receipt/v1/receipt.proto",
    "new4/fabric/v1/fabric.proto",
    "new4/heartbeat/v1/heartbeat.proto",
    "new4/model/v1/model.proto",
];

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../proto");
    let files: Vec<PathBuf> = PROTOS.iter().map(|p| root.join(p)).collect();
    for f in &files {
        println!("cargo:rerun-if-changed={}", f.display());
    }
    let out = PathBuf::from(std::env::var("OUT_DIR")?);
    tonic_prost_build::configure()
        .file_descriptor_set_path(out.join("new4_descriptor.bin"))
        .compile_protos(&files, &[root])?;
    Ok(())
}
