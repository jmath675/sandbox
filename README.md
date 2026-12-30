# HTTP to gRPC for axum and tonic

Three working ways to put an HTTP/JSON API in front of a gRPC agent without implementing
`type Request`, `type Response` and `async fn call` for each endpoint. **Use B**, the tower layer in
`crates/transcode-layer`.

```rust
let transcoder = Transcoder::new(FILE_DESCRIPTOR_SET)?;

// One endpoint, attached with ServiceBuilder. {agent_id} fills the field of that name.
let get_agent = ServiceBuilder::new()
    .layer(transcoder.method("demo.v1.AgentService/GetAgent")?)
    .service(channel.clone());

// Or every RPC annotated with google.api.http, including ones added later.
let annotated = ServiceBuilder::new().layer(transcoder.layer()?).service(channel);

let app = Router::new()
    .route("/custom/{agent_id}", get_service(get_agent))
    .fallback_service(annotated);
```

The wrapped service can be a tonic `Channel`, a generated `*Server` in the same process, or either
one inside more tower middleware.

## Comparison

| | A: `typed-handler` | B: `transcode-layer` | C: `generated-gateway` |
|---|---|---|---|
| Idea | `unary(client, Client::get_agent)` infers the types | Layer that reads types from descriptors at runtime | Build script writes A's routes from the proto |
| Work per new RPC | One route line | None, with an annotation in the proto | None, with an annotation in the proto |
| Is real middleware | No, it is a service | Yes | No, it is a `Router` |
| Needs serde on messages (`pbjson`) | Yes | No | Yes |
| Mistakes are found | At compile time | At startup | At build time |
| Paths such as `/{id}:run` or `/{name=a/*}` | No | Yes | Build error |
| Contract tests passed | 33/33 | 33/33 | 33/33 |

Performance, from `cargo run --release -p conformance --example bench` (median of 3 rounds, 4 cores
shared with the agent, gateway called in-process, so compare rows rather than absolute values):

| | 120 B response, p50 | req/s | 46 KB response, p50 | req/s |
|---|---:|---:|---:|---:|
| tonic client, no HTTP | 119 µs | 40,587 | 649 µs | 4,146 |
| Hand-written handler | 121 µs | 38,130 | 795 µs | 3,462 |
| A (C runs the same code) | 117 µs | 39,461 | 793 µs | 3,348 |
| B | 118 µs | 38,362 | 1,027 µs | 2,040 |

Small messages show no measurable difference. On the large one B had 39% less throughput than A here
and 21% less in an earlier run. If a large-payload endpoint is hot, mount A on that route and leave
the rest on B; both are ordinary axum services.

## How it works

A generated tonic client method only does this:

```rust
self.inner.ready().await?;
let codec = tonic_prost::ProstCodec::default();       // the only typed part
let path = PathAndQuery::from_static("/demo.v1.AgentService/GetAgent");
self.inner.unary(request, path, codec).await          // tonic::client::Grpc, public API
```

B calls the same `tonic::client::Grpc` with a codec whose message type is picked at runtime
(`transcode-layer/src/codec.rs`, about 50 lines), so framing, trailers, status and size limits remain
tonic's. No fork or patch is involved.

## Behaviour to know about

- **Headers:** only `authorization`, `x-request-id`, `traceparent` and `tracestate` become gRPC
  metadata. Forwarding everything would let clients spoof internal headers. Change the list with
  `GatewayOptions::forward_headers`.
- **Unannotated RPCs** are not exposed unless `map_unannotated(true)`. Native gRPC on the same port is
  also opt-in (`native_grpc(true)`).
- **Server streaming** is sent as NDJSON, or SSE for `Accept: text/event-stream`. An error after the
  stream has started arrives as a last `{"error": ...}` event, since the 200 has already been sent.
- **Not supported:** client and bidirectional streaming (a startup error if annotated),
  `google.rpc.Status` error details, response metadata, and gRPC compression.

## Layout

| Crate | Purpose |
|---|---|
| `gateway-core` | Error mapping, header policy, streaming and annotation parsing shared by all three |
| `transcode-layer` | B |
| `typed-handler` | A |
| `gateway-codegen`, `generated-gateway` | C |
| `demo-proto`, `conformance` | Example proto, demo agent, shared contract tests, benchmark |
| `gateway-server` | Deployable gateway binary, see [docs/kubernetes.md](docs/kubernetes.md) |
| `secure-proxy` | mTLS wrapper for services outside Kubernetes, see [docs/secure-networking.md](docs/secure-networking.md) |

```sh
cargo test --workspace
cargo run -p conformance --bin demo-agent            # agent on :50051
cargo run -p transcode-layer --example gateway       # gateway on :3000
curl localhost:3000/v1/agents/a1
```
