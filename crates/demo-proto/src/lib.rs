//! Generated code shared by every architecture, the demo agent and the tests.
pub mod v1 {
    tonic::include_proto!("demo.v1");
    include!(concat!(env!("OUT_DIR"), "/demo.v1.serde.rs"));
}

/// Encoded `FileDescriptorSet`, including `google.api.http` options.
pub const FILE_DESCRIPTOR_SET: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/descriptor.bin"));
