use std::{
    convert::Infallible,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
};

use axum::{
    body::{Body, HttpBody},
    extract::{FromRequestParts, RawPathParams},
};
use gateway_core::{
    Rejection, StreamFormat, json_response, read_json_body, rules::BodyRule, status_response,
    stream_response,
};
use http::{HeaderMap, Method, Request, Response, StatusCode, header, request::Parts};
use prost_reflect::{DynamicMessage, Value};
use tonic::{Status, body::Body as GrpcBody, client::Grpc};
use tower::{BoxError, Service, ServiceExt};

use crate::{Config, Endpoint, Routing, Shared, codec::DynamicCodec, fields};

/// The service produced by [`TranscodeLayer`](crate::TranscodeLayer).
#[derive(Clone, Debug)]
pub struct Transcode<S> {
    pub(crate) shared: Arc<Shared>,
    pub(crate) inner: S,
}

impl<S, B> Service<Request<Body>> for Transcode<S>
where
    S: Service<Request<GrpcBody>, Response = Response<B>> + Clone + Send + 'static,
    S::Error: Into<BoxError>,
    S::Future: Send,
    B: HttpBody<Data = axum::body::Bytes> + Send + 'static,
    B::Error: Into<BoxError>,
{
    type Response = Response<Body>;
    type Error = Infallible;
    type Future = Pin<Box<dyn Future<Output = Result<Response<Body>, Infallible>> + Send>>;

    fn poll_ready(&mut self, _: &mut Context<'_>) -> Poll<Result<(), Infallible>> {
        // Readiness of the inner service is awaited in `call`, where a failure can still be
        // turned into an HTTP response.
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, request: Request<Body>) -> Self::Future {
        let shared = self.shared.clone();
        let inner = self.inner.clone();
        Box::pin(async move { Ok(shared.handle(inner, request).await) })
    }
}

impl Shared {
    async fn handle<S, B>(&self, inner: S, request: Request<Body>) -> Response<Body>
    where
        S: Service<Request<GrpcBody>, Response = Response<B>> + Send,
        S::Error: Into<BoxError>,
        S::Future: Send,
        B: HttpBody<Data = axum::body::Bytes> + Send + 'static,
        B::Error: Into<BoxError>,
    {
        if matches!(
            self.routing,
            Routing::Table {
                native_grpc: true,
                ..
            }
        ) && is_grpc(&request)
        {
            return match inner.oneshot(request.map(GrpcBody::new)).await {
                Ok(response) => response.map(Body::new),
                Err(error) => Status::from_error(error.into()).into_http(),
            };
        }
        let (mut parts, body) = request.into_parts();
        let (endpoint, params) = match self.route(&mut parts).await {
            Ok(found) => found,
            Err(response) => return response,
        };
        let message = match endpoint
            .read_request(&self.config, &parts, params, body)
            .await
        {
            Ok(message) => message,
            Err(rejection) => return rejection.into_response(),
        };
        match endpoint
            .call(&self.config, inner, message, &parts.headers)
            .await
        {
            Ok(response) => response,
            Err(status) => status_response(&status),
        }
    }

    async fn route(
        &self,
        parts: &mut Parts,
    ) -> Result<(Arc<Endpoint>, Vec<(String, String)>), Response<Body>> {
        let bad_request = |e: String| Rejection::BadRequest(e).into_response();
        let routes = match &self.routing {
            Routing::Fixed(endpoint) => {
                let params = match RawPathParams::from_request_parts(parts, &()).await {
                    Ok(params) => params
                        .iter()
                        .map(|(k, v)| (k.to_owned(), v.to_owned()))
                        .collect(),
                    // Not mounted on an axum route, so there are no parameters to read.
                    Err(axum::extract::rejection::RawPathParamsRejection::MissingPathParams(_)) => {
                        Vec::new()
                    }
                    Err(e) => return Err(bad_request(e.to_string())),
                };
                return Ok((endpoint.clone(), params));
            }
            Routing::Table { routes, .. } => routes,
        };
        let wanted = if parts.method == Method::HEAD {
            &Method::GET
        } else {
            &parts.method
        };
        let mut path_exists = false;
        for route in routes {
            let Some(captures) = route.template.matches(parts.uri.path()) else {
                continue;
            };
            path_exists = true;
            if route.method == *wanted || route.method.as_str() == "*" {
                let captures = captures.map_err(bad_request)?;
                let params = captures
                    .into_iter()
                    .map(|(k, v)| (k.to_owned(), v))
                    .collect();
                return Ok((route.endpoint.clone(), params));
            }
        }
        let mut response = status_response(&if path_exists {
            Status::unimplemented("method not allowed")
        } else {
            Status::not_found("no such route")
        });
        if path_exists {
            *response.status_mut() = StatusCode::METHOD_NOT_ALLOWED;
        }
        Err(response)
    }
}

impl Endpoint {
    async fn read_request(
        &self,
        config: &Config,
        parts: &Parts,
        params: Vec<(String, String)>,
        body: Body,
    ) -> Result<DynamicMessage, Rejection> {
        let by_verb = match parts.method {
            Method::GET | Method::HEAD | Method::DELETE => BodyRule::None,
            _ => BodyRule::Whole,
        };
        let rule = self.body.as_ref().unwrap_or(&by_verb);
        let body = match rule {
            BodyRule::None => Default::default(),
            _ => read_json_body(&parts.headers, body, config.options.max_body_bytes).await?,
        };
        let mut message = fields::from_body(self.rpc.input(), rule, &body)?;
        let query = parts.uri.query().unwrap_or_default();
        for (name, value) in form_urlencoded::parse(query.as_bytes()) {
            if *rule == BodyRule::Whole {
                return Err(Rejection::BadRequest(format!("unknown parameter {name:?}")));
            }
            fields::set_field(&mut message, &name, &value)?;
        }
        // The path goes last so nothing can override the resource the route was matched on.
        for (name, value) in params {
            fields::set_field(&mut message, &name, &value)?;
        }
        Ok(message)
    }

    /// What a generated tonic client method does, with the types looked up instead of hard-coded.
    async fn call<S, B>(
        &self,
        config: &Config,
        inner: S,
        message: DynamicMessage,
        headers: &HeaderMap,
    ) -> Result<Response<Body>, Status>
    where
        S: Service<Request<GrpcBody>, Response = Response<B>> + Send,
        S::Error: Into<BoxError>,
        S::Future: Send,
        B: HttpBody<Data = axum::body::Bytes> + Send + 'static,
        B::Error: Into<BoxError>,
    {
        let streaming = self.rpc.is_server_streaming();
        let request = config.options.grpc_request(message, headers, streaming);
        let codec = DynamicCodec {
            response: self.rpc.output(),
        };
        let path = self.path.clone();
        let mut grpc = Grpc::new(inner).max_decoding_message_size(config.max_message_bytes);

        if streaming {
            let call = async {
                grpc.ready()
                    .await
                    .map_err(|e| Status::from_error(e.into()))?;
                grpc.server_streaming(request, path, codec).await
            };
            let stream = config.options.with_deadline(call).await?.into_inner();
            let field = self.response_body.clone();
            let json = config.json.clone();
            let encode = move |message: &DynamicMessage| to_json(message, field.as_ref(), &json);
            return Ok(stream_response(
                StreamFormat::negotiate(headers),
                stream,
                encode,
            ));
        }
        let call = async {
            grpc.ready()
                .await
                .map_err(|e| Status::from_error(e.into()))?;
            grpc.unary(request, path, codec).await
        };
        let message = config.options.with_deadline(call).await?.into_inner();
        Ok(json_response(to_json(
            &message,
            self.response_body.as_ref(),
            &config.json,
        )?))
    }
}

fn to_json(
    message: &DynamicMessage,
    field: Option<&prost_reflect::FieldDescriptor>,
    options: &prost_reflect::SerializeOptions,
) -> Result<Vec<u8>, Status> {
    let failed = |e: serde_json::Error| Status::internal(format!("cannot encode response: {e}"));
    let mut out = Vec::with_capacity(256);
    let Some(field) = field else {
        message
            .serialize_with_options(&mut serde_json::Serializer::new(&mut out), options)
            .map_err(failed)?;
        return Ok(out);
    };
    if let Value::Message(inner) = &*message.get_field(field) {
        return to_json(inner, None, options);
    }
    // Scalars and lists have no standalone serializer, so encode the message and pick the field.
    let options = options.clone().skip_default_fields(false);
    let mut whole = message
        .serialize_with_options(serde_json::value::Serializer, &options)
        .map_err(failed)?;
    serde_json::to_vec(&whole[field.json_name()].take()).map_err(failed)
}

fn is_grpc(request: &Request<Body>) -> bool {
    let content_type = request.headers().get(header::CONTENT_TYPE);
    content_type.is_some_and(|v| {
        let v = v.as_bytes();
        v == b"application/grpc" || v.starts_with(b"application/grpc+")
    })
}
