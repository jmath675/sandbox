//! Wraps a generated tonic client method as an HTTP endpoint, inferring its message types.
//!
//! ```ignore
//! Router::new().route(
//!     "/v1/agents/{agent_id}",
//!     get_service(unary(client, AgentServiceClient::get_agent)),
//! )
//! ```
//!
//! Messages need serde implementations that follow proto3 JSON, e.g. from `pbjson-build`.
mod params;

use std::{
    convert::Infallible,
    marker::PhantomData,
    pin::Pin,
    task::{Context, Poll},
};

use axum::{
    body::Body,
    extract::{FromRequestParts, RawPathParams, rejection::RawPathParamsRejection},
};
use gateway_core::{
    GatewayOptions, Rejection, StreamFormat, json_response, read_json_body, rules::BodyRule,
    status_response, stream_response,
};
use http::{HeaderMap, Method, Request, Response, request::Parts};
use serde::{Serialize, de::DeserializeOwned};
use tonic::{Status, Streaming};
use tower::Service;

/// Implemented by every generated client method, e.g. `AgentServiceClient::get_agent`.
///
/// The indirection exists because stable Rust cannot say "the future returned by this
/// `AsyncFn(&mut C)` is `Send`" directly. Never implement it by hand.
pub trait ClientMethod<'a, C: 'a, Req, Resp>:
    Fn(&'a mut C, tonic::Request<Req>) -> <Self as ClientMethod<'a, C, Req, Resp>>::Future
{
    type Future: Future<Output = Result<tonic::Response<Resp>, Status>> + Send + 'a;
}

impl<'a, F, Fut, C: 'a, Req, Resp> ClientMethod<'a, C, Req, Resp> for F
where
    F: Fn(&'a mut C, tonic::Request<Req>) -> Fut,
    Fut: Future<Output = Result<tonic::Response<Resp>, Status>> + Send + 'a,
{
    type Future = Fut;
}

type Respond<Resp> = fn(Resp, &HeaderMap) -> Result<Response<Body>, Status>;

/// A tower service calling one RPC.
pub struct Endpoint<C, F, Req, Resp> {
    client: C,
    method: F,
    options: GatewayOptions,
    body: Option<BodyRule>,
    streaming: bool,
    respond: Respond<Resp>,
    request: PhantomData<fn(Req)>,
}

/// Exposes a unary RPC.
pub fn unary<C, F, Req, Resp>(client: C, method: F) -> Endpoint<C, F, Req, Resp>
where
    F: for<'a> ClientMethod<'a, C, Req, Resp>,
    Resp: Serialize,
{
    Endpoint::new(client, method, false, |message, _| {
        to_json(&message).map(json_response)
    })
}

/// Exposes a server-streaming RPC as newline-delimited JSON or server-sent events.
pub fn server_streaming<C, F, Req, Resp>(
    client: C,
    method: F,
) -> Endpoint<C, F, Req, Streaming<Resp>>
where
    F: for<'a> ClientMethod<'a, C, Req, Streaming<Resp>>,
    Resp: Serialize + Send + 'static,
{
    Endpoint::new(client, method, true, |stream, headers| {
        Ok(stream_response(
            StreamFormat::negotiate(headers),
            stream,
            to_json::<Resp>,
        ))
    })
}

fn to_json<T: Serialize>(message: &T) -> Result<Vec<u8>, Status> {
    serde_json::to_vec(message)
        .map_err(|e| Status::internal(format!("cannot encode response: {e}")))
}

impl<C, F, Req, Resp> Endpoint<C, F, Req, Resp> {
    fn new(client: C, method: F, streaming: bool, respond: Respond<Resp>) -> Self {
        Self {
            client,
            method,
            options: GatewayOptions::default(),
            body: None,
            streaming,
            respond,
            request: PhantomData,
        }
    }

    pub fn options(mut self, options: GatewayOptions) -> Self {
        self.options = options;
        self
    }

    /// Overrides how the HTTP body is used. By default `GET` and `DELETE` ignore it and other
    /// verbs treat it as the whole message.
    pub fn body(mut self, rule: BodyRule) -> Self {
        self.body = Some(rule);
        self
    }
}

impl<C: Clone, F: Clone, Req, Resp> Clone for Endpoint<C, F, Req, Resp> {
    fn clone(&self) -> Self {
        Self {
            client: self.client.clone(),
            method: self.method.clone(),
            options: self.options.clone(),
            body: self.body.clone(),
            streaming: self.streaming,
            respond: self.respond,
            request: PhantomData,
        }
    }
}

impl<C, F, Req, Resp> Service<Request<Body>> for Endpoint<C, F, Req, Resp>
where
    C: Clone + Send + 'static,
    F: for<'a> ClientMethod<'a, C, Req, Resp> + Clone + Send + 'static,
    Req: DeserializeOwned + Send + 'static,
    Resp: Send + 'static,
{
    type Response = Response<Body>;
    type Error = Infallible;
    type Future = Pin<Box<dyn Future<Output = Result<Response<Body>, Infallible>> + Send>>;

    fn poll_ready(&mut self, _: &mut Context<'_>) -> Poll<Result<(), Infallible>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, request: Request<Body>) -> Self::Future {
        let this = self.clone();
        Box::pin(async move { Ok(this.handle(request).await) })
    }
}

impl<C, F, Req, Resp> Endpoint<C, F, Req, Resp>
where
    F: for<'a> ClientMethod<'a, C, Req, Resp>,
    Req: DeserializeOwned,
{
    async fn handle(self, request: Request<Body>) -> Response<Body> {
        let Self {
            mut client,
            method,
            options,
            body: rule,
            streaming,
            respond,
            ..
        } = self;
        let (mut parts, body) = request.into_parts();
        let message = match read_request::<Req>(&options, rule, &mut parts, body).await {
            Ok(message) => message,
            Err(rejection) => return rejection.into_response(),
        };
        let request = options.grpc_request(message, &parts.headers, streaming);
        let reply = options.with_deadline(method(&mut client, request)).await;
        reply
            .and_then(|reply| respond(reply.into_inner(), &parts.headers))
            .unwrap_or_else(|status| status_response(&status))
    }
}

async fn read_request<Req: DeserializeOwned>(
    options: &GatewayOptions,
    rule: Option<BodyRule>,
    parts: &mut Parts,
    body: Body,
) -> Result<Req, Rejection> {
    let rule = rule.unwrap_or(match parts.method {
        Method::GET | Method::HEAD | Method::DELETE => BodyRule::None,
        _ => BodyRule::Whole,
    });
    let bytes = match rule {
        BodyRule::None => Default::default(),
        _ => read_json_body(&parts.headers, body, options.max_body_bytes).await?,
    };
    let path = match RawPathParams::from_request_parts(parts, &()).await {
        Ok(path) => Some(path),
        Err(RawPathParamsRejection::MissingPathParams(_)) => None,
        Err(e) => return Err(Rejection::bad_request(e)),
    };
    let query = parts.uri.query().unwrap_or_default();
    if rule == BodyRule::Whole && !query.is_empty() {
        return Err(Rejection::BadRequest(
            "query parameters are not allowed here".into(),
        ));
    }

    let mut message = params::Message::from_body(&rule, &bytes)?;
    message.set_all(form_urlencoded::parse(query.as_bytes()))?;
    // The path goes last so nothing can override the resource the route was matched on.
    message.set_all(path.iter().flatten().map(|(k, v)| (k.into(), v.into())))?;
    message.deserialize().map_err(Rejection::bad_request)
}
