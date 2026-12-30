use std::{sync::Arc, time::Duration};

use http::{HeaderMap, HeaderName, header};
use tonic::metadata::MetadataMap;

/// Behaviour common to every endpoint behind a gateway.
#[derive(Clone, Debug)]
pub struct GatewayOptions {
    /// Time allowed for a unary call, or for a streaming call to start responding. Reading the
    /// request body gets the same time again.
    pub timeout: Option<Duration>,
    pub max_body_bytes: usize,
    /// HTTP request headers copied into gRPC metadata. This is an allowlist because agents often
    /// trust metadata: forwarding everything would let a client spoof internal headers.
    pub forward_headers: Arc<[HeaderName]>,
}

impl Default for GatewayOptions {
    fn default() -> Self {
        Self {
            timeout: None,
            max_body_bytes: 2 * 1024 * 1024,
            forward_headers: Arc::new([
                header::AUTHORIZATION,
                HeaderName::from_static("x-request-id"),
                HeaderName::from_static("traceparent"),
                HeaderName::from_static("tracestate"),
            ]),
        }
    }
}

impl GatewayOptions {
    pub fn timeout(mut self, timeout: Duration) -> Self {
        self.timeout = Some(timeout);
        self
    }

    pub fn max_body_bytes(mut self, limit: usize) -> Self {
        self.max_body_bytes = limit;
        self
    }

    /// Replaces the default header allowlist.
    pub fn forward_headers(mut self, names: impl IntoIterator<Item = HeaderName>) -> Self {
        self.forward_headers = names.into_iter().collect();
        self
    }

    /// Wraps a message in a gRPC request carrying the allowed headers.
    ///
    /// `grpc-timeout` is only sent for unary calls: many servers apply it to the whole stream.
    pub fn grpc_request<T>(
        &self,
        message: T,
        headers: &HeaderMap,
        streaming: bool,
    ) -> tonic::Request<T> {
        let mut forwarded = HeaderMap::new();
        for name in self.forward_headers.iter() {
            for value in headers.get_all(name) {
                forwarded.append(name.clone(), value.clone());
            }
        }
        let mut request = tonic::Request::new(message);
        *request.metadata_mut() = MetadataMap::from_headers(forwarded);
        if let Some(timeout) = self.timeout.filter(|_| !streaming) {
            request.set_timeout(timeout);
        }
        request
    }

    /// Awaits a gRPC call, enforcing the deadline locally so an agent that ignores
    /// `grpc-timeout` cannot hang the HTTP client.
    pub async fn with_deadline<T>(
        &self,
        call: impl Future<Output = Result<T, tonic::Status>>,
    ) -> Result<T, tonic::Status> {
        let expired = || tonic::Status::deadline_exceeded("upstream deadline exceeded");
        let Some(timeout) = self.timeout else {
            return call.await.map_err(connection_lost_is_unavailable);
        };
        match tokio::time::timeout(timeout, call).await {
            // tonic's own channel timer reports expiry as CANCELLED, which would become a 499.
            Ok(Err(status)) if is_tonic_timeout(&status) => Err(expired()),
            Ok(result) => result.map_err(connection_lost_is_unavailable),
            Err(_) => Err(expired()),
        }
    }
}

fn is_tonic_timeout(status: &tonic::Status) -> bool {
    status.code() == tonic::Code::Cancelled && status.message() == "Timeout expired"
}

/// tonic reports a dropped connection as UNKNOWN (HTTP 500) or CANCELLED (499). gRPC defines that case as
/// UNAVAILABLE (HTTP 503), which tells clients and load balancers that it is transient.
fn connection_lost_is_unavailable(status: tonic::Status) -> tonic::Status {
    let source = std::error::Error::source(&status);
    let transport = source.is_some_and(|error| error.is::<tonic::transport::Error>());
    if transport && matches!(status.code(), tonic::Code::Unknown | tonic::Code::Cancelled) {
        return tonic::Status::unavailable("connection to upstream lost");
    }
    status
}
