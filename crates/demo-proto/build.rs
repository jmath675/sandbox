use prost::Message;
use std::{env, error::Error, fs, path::PathBuf};

fn main() -> Result<(), Box<dyn Error>> {
    println!("cargo:rerun-if-changed=proto");
    let out = PathBuf::from(env::var("OUT_DIR")?);

    // protox is a pure-Rust protoc, so no system dependency is needed.
    let mut compiler = protox::Compiler::new(["proto"])?;
    compiler
        .include_imports(true)
        .open_file("demo/v1/agent.proto")?;

    // These bytes keep custom options (google.api.http); re-encoding the prost_types struct loses them.
    let raw = compiler.encode_file_descriptor_set();
    fs::write(out.join("descriptor.bin"), &raw)?;
    let fds = protox::prost_reflect::prost_types::FileDescriptorSet::decode(raw.as_slice())?;

    // Architecture B needs only descriptor.bin. A and C also need serde impls, hence pbjson.
    tonic_prost_build::configure()
        .compile_well_known_types(true)
        .extern_path(".google.protobuf", "::pbjson_types")
        .compile_fds(fds)?;
    pbjson_build::Builder::new()
        .register_descriptors(&raw)?
        .build(&[".demo.v1"])?;
    Ok(())
}
