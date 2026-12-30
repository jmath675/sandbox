use std::{env, error::Error, fs, path::PathBuf};

fn main() -> Result<(), Box<dyn Error>> {
    // The descriptors are compiled into this script, so Cargo reruns it when they change.
    println!("cargo:rerun-if-changed=build.rs");
    let code = gateway_codegen::generate(
        demo_proto::FILE_DESCRIPTOR_SET,
        &[("demo.v1", "::demo_proto::v1")],
        true,
    )?;
    fs::write(PathBuf::from(env::var("OUT_DIR")?).join("gateway.rs"), code)?;
    Ok(())
}
