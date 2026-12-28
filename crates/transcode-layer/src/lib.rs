//! HTTP/JSON to gRPC transcoding as a tower [`Layer`].
//!
//! The layer turns any gRPC service (a [`tonic::transport::Channel`], a generated `*Server`, or
//! either of those wrapped in more middleware) into an HTTP/JSON service. Message types come
//! from the protobuf descriptors at runtime, so there is nothing to write per endpoint.
//!
//! ```ignore
//! let transcoder = Transcoder::new(FILE_DESCRIPTOR_SET)?;
//!
//! // Every RPC annotated with `google.api.http`:
//! let app = Router::new().fallback_service(
//!     ServiceBuilder::new().layer(transcoder.layer()?).service(channel.clone()),
//! );
//!
//! // Or one endpoint, on a path of your choosing, no annotation needed:
//! let app = Router::new().route("/agents/{agent_id}", get_service(
//!     ServiceBuilder::new().layer(transcoder.method("demo.v1.AgentService/GetAgent")?).service(channel),
//! ));
//! ```
mod codec;
mod fields;
mod service;
mod template;

use std::{fmt, sync::Arc};

pub use gateway_core::GatewayOptions;
use gateway_core::rules::{BodyRule, HttpRule, http_rules};
use http::Method;
use http::uri::PathAndQuery;
use prost_reflect::{DescriptorPool, FieldDescriptor, MethodDescriptor, SerializeOptions};
use template::Template;
use tower::Layer;

pub use service::Transcode;

/// A problem with the descriptors or routes, reported at startup rather than per request.
#[derive(Debug)]
pub struct BuildError(String);

impl fmt::Display for BuildError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for BuildError {}

/// Builds [`TranscodeLayer`]s from a set of protobuf descriptors.
#[derive(Clone, Debug)]
pub struct Transcoder {
    pool: DescriptorPool,
    config: Config,
    map_unannotated: bool,
    native_grpc: bool,
}

#[derive(Clone, Debug)]
struct Config {
    options: GatewayOptions,
    json: SerializeOptions,
    max_message_bytes: usize,
}

impl Transcoder {
    /// Takes an encoded `FileDescriptorSet` that includes imports.
    pub fn new(file_descriptor_set: &[u8]) -> Result<Self, BuildError> {
        let pool = DescriptorPool::decode(file_descriptor_set)
            .map_err(|e| BuildError(format!("invalid file descriptor set: {e}")))?;
        let config = Config {
            options: GatewayOptions::default(),
            json: SerializeOptions::new(),
            max_message_bytes: 4 * 1024 * 1024,
        };
        Ok(Self {
            pool,
            config,
            map_unannotated: false,
            native_grpc: false,
        })
    }

    pub fn options(mut self, options: GatewayOptions) -> Self {
        self.config.options = options;
        self
    }

    /// Include fields holding their default value in responses. Off by default, as in proto3 JSON.
    pub fn emit_default_fields(mut self, emit: bool) -> Self {
        self.config.json = self.config.json.skip_default_fields(!emit);
        self
    }

    /// Largest message accepted from the agent. Defaults to tonic's 4 MiB.
    pub fn max_message_bytes(mut self, limit: usize) -> Self {
        self.config.max_message_bytes = limit;
        self
    }

    /// Also expose RPCs without an HTTP annotation, as `POST /package.Service/Method`.
    ///
    /// Off by default so that adding an internal RPC does not publish it over HTTP.
    pub fn map_unannotated(mut self, map: bool) -> Self {
        self.map_unannotated = map;
        self
    }

    /// Let native gRPC requests through [`layer`](Self::layer) untouched, serving both protocols
    /// on one port. Off by default because it exposes *every* RPC of the wrapped service and
    /// bypasses the header allowlist.
    pub fn native_grpc(mut self, allow: bool) -> Self {
        self.native_grpc = allow;
        self
    }

    /// Transcodes every RPC in the descriptor set according to its `google.api.http` options.
    pub fn layer(&self) -> Result<TranscodeLayer, BuildError> {
        let mut routes = Vec::new();
        for method in self
            .pool
            .services()
            .flat_map(|s| s.methods().collect::<Vec<_>>())
        {
            let mut rules = http_rules(&self.pool, &method)
                .map_err(|e| BuildError(format!("{}: {e}", method.full_name())))?;
            if rules.is_empty() && self.map_unannotated && !method.is_client_streaming() {
                rules.push(HttpRule {
                    method: Method::POST,
                    template: rpc_path(&method),
                    body: BodyRule::Whole,
                    response_body: None,
                });
            }
            for rule in rules {
                let endpoint =
                    Endpoint::new(&method, Some(rule.body), rule.response_body.as_deref())?;
                let template = Template::parse(&rule.template)
                    .map_err(|e| BuildError(format!("{}: {e}", method.full_name())))?;
                for path in template.fields() {
                    check_path(&method, path)?;
                }
                routes.push(Route {
                    method: rule.method,
                    template,
                    endpoint: Arc::new(endpoint),
                });
            }
        }
        if routes.is_empty() {
            return Err(BuildError(
                "no RPC in the descriptor set has an HTTP mapping".into(),
            ));
        }
        routes.sort_by(|a, b| a.template.priority(&b.template));
        let routing = Routing::Table {
            routes,
            native_grpc: self.native_grpc,
        };
        Ok(self.build(routing))
    }

    /// Transcodes a single RPC, named `package.Service/Method`, on whatever route it is mounted.
    ///
    /// Axum path parameters fill the fields with the same name. `GET` and `DELETE` take the
    /// remaining fields from the query string, other verbs from the body.
    pub fn method(&self, name: &str) -> Result<TranscodeLayer, BuildError> {
        self.method_with(name, None)
    }

    /// Like [`method`](Self::method), with the HTTP body filling only `field`.
    pub fn method_with_body(&self, name: &str, field: &str) -> Result<TranscodeLayer, BuildError> {
        self.method_with(name, Some(BodyRule::Field(field.to_owned())))
    }

    fn method_with(
        &self,
        name: &str,
        body: Option<BodyRule>,
    ) -> Result<TranscodeLayer, BuildError> {
        let found = name
            .trim_start_matches('/')
            .split_once('/')
            .and_then(|(service, method)| {
                let service = self.pool.get_service_by_name(service)?;
                service.methods().find(|m| m.name() == method)
            });
        let method = found.ok_or_else(|| BuildError(format!("unknown RPC {name:?}")))?;
        let endpoint = Endpoint::new(&method, body, None)?;
        Ok(self.build(Routing::Fixed(Arc::new(endpoint))))
    }

    fn build(&self, routing: Routing) -> TranscodeLayer {
        TranscodeLayer {
            shared: Arc::new(Shared {
                config: self.config.clone(),
                routing,
            }),
        }
    }
}

#[derive(Debug)]
struct Shared {
    config: Config,
    routing: Routing,
}

#[derive(Debug)]
enum Routing {
    /// Mounted on an axum route, which has already matched the path.
    Fixed(Arc<Endpoint>),
    /// Routes by `google.api.http` template, which axum's path syntax cannot fully express.
    Table {
        routes: Vec<Route>,
        native_grpc: bool,
    },
}

#[derive(Debug)]
struct Route {
    method: Method,
    template: Template,
    endpoint: Arc<Endpoint>,
}

/// Everything needed to call one RPC. This is what generated clients hard-code per method.
#[derive(Debug)]
struct Endpoint {
    rpc: MethodDescriptor,
    path: PathAndQuery,
    /// `None` picks by HTTP verb at request time.
    body: Option<BodyRule>,
    response_body: Option<FieldDescriptor>,
}

impl Endpoint {
    fn new(
        rpc: &MethodDescriptor,
        mut body: Option<BodyRule>,
        response_body: Option<&str>,
    ) -> Result<Self, BuildError> {
        let error = |why: String| BuildError(format!("{}: {why}", rpc.full_name()));
        if rpc.is_client_streaming() {
            return Err(error(
                "client streaming cannot be mapped to HTTP/JSON".into(),
            ));
        }
        if let Some(BodyRule::Field(name)) = &mut body {
            let field = fields::lookup(&rpc.input(), name)
                .ok_or_else(|| error(format!("body field {name:?} does not exist")))?;
            *name = field.json_name().to_owned();
        }
        let response_body = match response_body {
            None => None,
            Some(name) => Some(
                fields::lookup(&rpc.output(), name)
                    .ok_or_else(|| error(format!("response_body field {name:?} does not exist")))?,
            ),
        };
        let path = rpc_path(rpc).parse().map_err(|e| error(format!("{e}")))?;
        Ok(Self {
            rpc: rpc.clone(),
            path,
            body,
            response_body,
        })
    }
}

fn rpc_path(rpc: &MethodDescriptor) -> String {
    format!("/{}/{}", rpc.parent_service().full_name(), rpc.name())
}

fn check_path(rpc: &MethodDescriptor, path: &str) -> Result<(), BuildError> {
    let mut message = Some(rpc.input());
    for segment in path.split('.') {
        let field = message
            .as_ref()
            .and_then(|m| fields::lookup(m, segment))
            .ok_or_else(|| {
                BuildError(format!(
                    "{}: path variable {path:?} is not a field",
                    rpc.full_name()
                ))
            })?;
        message = field.kind().as_message().cloned();
    }
    Ok(())
}

/// See the [crate docs](crate). Created by [`Transcoder`].
#[derive(Clone, Debug)]
pub struct TranscodeLayer {
    shared: Arc<Shared>,
}

impl<S> Layer<S> for TranscodeLayer {
    type Service = Transcode<S>;

    fn layer(&self, inner: S) -> Transcode<S> {
        Transcode {
            shared: self.shared.clone(),
            inner,
        }
    }
}
