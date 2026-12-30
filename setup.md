# Set up a router and add an endpoint

You will run the demo, write your own router, then add a new endpoint to it. The router turns HTTP/JSON
into gRPC calls to an agent:

```text
curl --HTTP/JSON--> your router (axum) --gRPC--> agent (tonic)
```

You need Rust 1.88 or newer and `curl`. You do not need `protoc`. Run every command from the repository root.

## 1. Run the demo

Terminal 1, the agent:

```sh
cargo run -p conformance --bin demo-agent
```

Terminal 2, a ready-made router:

```sh
cargo run -p transcode-layer --example gateway
```

Terminal 3:

```sh
curl localhost:3000/v1/agents/a1
```

You should see JSON starting with `{"agentId":"a1"`. Stop the router with Ctrl-C and leave the agent running.

## 2. Write your own router

Create `crates/transcode-layer/examples/my_router.rs`:

```rust
use std::time::Duration;

use axum::{Router, routing::get};
use tonic::transport::Channel;
use tower::ServiceBuilder;
use transcode_layer::{GatewayOptions, Transcoder};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    // The agent to call. "Lazy" means the router starts even if the agent is not up yet.
    let agent = Channel::from_static("http://127.0.0.1:50051").connect_lazy();

    // Reads the endpoints and message types from the compiled proto file.
    let transcoder = Transcoder::new(demo_proto::FILE_DESCRIPTOR_SET)?
        .options(GatewayOptions::default().timeout(Duration::from_secs(10)));

    // Serves every RPC that has a google.api.http annotation in the proto file.
    let api = ServiceBuilder::new()
        .layer(transcoder.layer()?)
        .service(agent.clone());

    let app = Router::new()
        .route("/healthz", get(|| async { "ok" }))
        .fallback_service(api);

    let listener = tokio::net::TcpListener::bind("127.0.0.1:3000").await?;
    axum::serve(listener, app).await?;
    Ok(())
}
```

Run it in terminal 2:

```sh
cargo run -p transcode-layer --example my_router
```

Check it from terminal 3:

```sh
curl localhost:3000/healthz
curl localhost:3000/v1/agents/a1
```

## 3. Add a new endpoint

The example is `GET /v1/agents/{agent_id}/tasks/{task_id}`, which returns one task.

**Describe it.** In `crates/demo-proto/proto/demo/v1/agent.proto`, add this inside `service AgentService { ... }`:

```proto
  rpc GetTask(GetTaskRequest) returns (Task) {
    option (google.api.http) = { get: "/v1/agents/{agent_id}/tasks/{task_id}" };
  }
```

and this at the end of the file:

```proto
message GetTaskRequest { string agent_id = 1; string task_id = 2; bool verbose = 3; }
```

Names in `{braces}` must match fields of the request message. Fields not in the path, like `verbose`, come
from the query string.

**Implement it in the agent.** In `crates/conformance/src/agent.rs`, add this inside
`impl AgentService for DemoAgent { ... }`, for example just above `async fn ping`:

```rust
    async fn get_task(
        &self,
        request: Request<demo_proto::v1::GetTaskRequest>,
    ) -> Result<Response<Task>, Status> {
        let request = request.into_inner();
        if request.task_id == "missing" {
            return Err(Status::not_found("no such task"));
        }
        let title = if request.verbose { "a long title" } else { "short" };
        Ok(Response::new(Task {
            task_id: request.task_id,
            title: title.into(),
            ..Task::default()
        }))
    }
```

**Restart both programs** (steps 1 and 2). The router's code does not change: it finds the new endpoint in the
proto file.

```sh
curl localhost:3000/v1/agents/a1/tasks/t7
curl "localhost:3000/v1/agents/a1/tasks/t7?verbose=true"
curl -i localhost:3000/v1/agents/a1/tasks/missing
```

```text
{"taskId":"t7","title":"short"}
{"taskId":"t7","title":"a long title"}
HTTP/1.1 404 Not Found ... {"code":5,"message":"no such task","status":"NOT_FOUND"}
```

### Which annotation to use

| You want | Annotation |
|---|---|
| Read | `get: "/v1/things/{id}"` |
| Create, with one field as the body | `post: "/v1/things" body: "thing"` |
| Send the whole message as the body | `post: "/v1/things:run" body: "*"` |
| Delete | `delete: "/v1/things/{id}"` |

An RPC without an annotation stays private: the router answers 404.

## 4. Optional: choose the path in Rust

Use this to put one RPC on a different path, or to wrap it in its own middleware. In `my_router.rs`, add this
before `let app`:

```rust
    let get_task = ServiceBuilder::new()
        .layer(transcoder.method("demo.v1.AgentService/GetTask")?)
        .service(agent);
```

and this line to the router, before `.fallback_service(api)`:

```rust
        .route("/tasks/{agent_id}/{task_id}", axum::routing::get_service(get_task))
```

```sh
curl localhost:3000/tasks/a1/t7
```

## 5. Test it

Add this to the end of `crates/conformance/tests/arch_b_mounting.rs`, which already has the helpers it uses:

```rust
#[tokio::test]
async fn get_task() {
    let app = full_gateway().await;
    let (status, body) = send(app.clone(), "GET", "/v1/agents/a1/tasks/t7", "").await;
    assert_eq!((status, &body["taskId"]), (StatusCode::OK, &json!("t7")));
    let (status, _) = send(app, "GET", "/v1/agents/a1/tasks/missing", "").await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}
```

```sh
cargo test -p conformance get_task
cargo test --workspace
```

## Use your own agent

Your agent can be written in any language that supports gRPC. The router only needs its `.proto` file. This
example uses a file `hello.proto` with `package hello.v1;`. Copying the demo crate keeps the demo working:

```sh
cp -r crates/demo-proto crates/my-proto
rm -r crates/my-proto/proto/demo
mkdir -p crates/my-proto/proto/hello/v1
cp /path/to/hello.proto crates/my-proto/proto/hello/v1/
sed -i.bak 's/name = "demo-proto"/name = "my-proto"/' crates/my-proto/Cargo.toml
sed -i.bak 's#demo/v1/agent.proto#hello/v1/hello.proto#; s/\.demo\.v1/.hello.v1/' crates/my-proto/build.rs
sed -i.bak 's/demo\.v1/hello.v1/g' crates/my-proto/src/lib.rs
rm crates/my-proto/*.bak crates/my-proto/src/*.bak
```

1. If the RPCs have no HTTP annotations, add them as in step 3, along with
   `import "google/api/annotations.proto";`. The agent itself does not need to change.
2. Add `my-proto = { path = "../my-proto" }` under `[dev-dependencies]` in `crates/transcode-layer/Cargo.toml`.
3. In your router, replace `demo_proto` with `my_proto`, and change the address in `Channel::from_static`.

## If something goes wrong

| You see | Cause |
|---|---|
| 503 `UNAVAILABLE` | The agent is not running, or the address is wrong |
| 404 `no such route` | No annotation, a different path, or the router was not restarted |
| 501 `UNIMPLEMENTED` | The agent was not restarted after you added the RPC |
| 400 `unknown parameter` | A query or path name is not a field of the request message |
| 415 | Send `content-type: application/json` with the body |
| `is already bound to` at startup | Two RPCs use the same method and path |
| `axum cannot match` while building | `generated-gateway`, a prototype, does not support paths like `/{id}:run`. The router does. Use another path, or remove `crates/generated-gateway`, its line in `crates/conformance/Cargo.toml` and `tests/arch_c_codegen.rs` |

To deploy to Kubernetes, see [docs/kubernetes.md](docs/kubernetes.md). `crates/gateway-server` is the deployable
router, and it also picks up new annotated endpoints without code changes.
