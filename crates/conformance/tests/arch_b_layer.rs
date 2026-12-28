//! Architecture B: a tower layer driven by protobuf descriptors.
use std::time::Duration;

use axum::Router;
use demo_proto::FILE_DESCRIPTOR_SET;
use tower::ServiceBuilder;
use transcode_layer::{GatewayOptions, Transcoder};

conformance::conformance_suite!(|channel| {
    let transcoder = Transcoder::new(FILE_DESCRIPTOR_SET)
        .unwrap()
        .options(GatewayOptions::default().timeout(Duration::from_secs(1)))
        .map_unannotated(true);
    let gateway = ServiceBuilder::new()
        .layer(transcoder.layer().unwrap())
        .service(channel);
    Router::new().fallback_service(gateway)
});
