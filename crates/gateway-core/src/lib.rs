//! HTTP-side plumbing shared by the gateway architectures: error mapping, metadata
//! forwarding, streaming bodies and `google.api.http` parsing.
mod options;
mod request;
mod response;
pub mod rules;

pub use options::GatewayOptions;
pub use request::{MAX_FIELD_DEPTH, read_json_body};
pub use response::{Rejection, StreamFormat, json_response, status_response, stream_response};
