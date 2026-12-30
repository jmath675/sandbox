//! Compares four ways of serving the same two RPCs against one shared demo agent:
//! a generated tonic client (no HTTP), a hand-written axum handler, architecture A
//! (`typed-handler`) and architecture B (`transcode-layer`). HTTP variants are called
//! in-process with `oneshot`, so no client socket is involved.
//!
//! Run with `cargo run --release -p conformance --example bench`.
use std::{
    sync::Arc,
    time::{Duration, Instant},
};

use axum::{
    Json, Router,
    body::{Body, Bytes},
    extract::Path,
    routing::{get, get_service, post, post_service},
};
use conformance::agent;
use demo_proto::{
    FILE_DESCRIPTOR_SET,
    v1::{
        GetAgentRequest, RunTaskRequest, Task, agent_service_client::AgentServiceClient as Client,
    },
};
use gateway_core::GatewayOptions;
use http::{Method, Request, StatusCode, header};
use http_body_util::BodyExt;
use tonic::{Status, transport::Channel};
use tower::{ServiceBuilder, ServiceExt};
use transcode_layer::Transcoder;
use typed_handler::unary;

const WARMUP: Duration = Duration::from_millis(250);
const MEASURE: Duration = Duration::from_millis(1000);
const CONCURRENCY: usize = 64;
const ROUNDS: usize = 3;
const TAG_COUNT: usize = 2000;
const SMALL_PATH: &str = "/v1/agents/a1";
const LARGE_PATH: &str = "/v1/tasks:run";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Workload {
    Small,
    Large,
}

impl Workload {
    const ALL: [Workload; 2] = [Workload::Small, Workload::Large];

    fn label(self) -> &'static str {
        match self {
            Workload::Small => "small: GET /v1/agents/a1",
            Workload::Large => "large: POST /v1/tasks:run",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Variant {
    Direct,
    HandWritten,
    Typed,
    Layer,
}

impl Variant {
    const ALL: [Variant; 4] = [
        Variant::Direct,
        Variant::HandWritten,
        Variant::Typed,
        Variant::Layer,
    ];

    fn label(self) -> &'static str {
        match self {
            Variant::Direct => "direct",
            Variant::HandWritten => "hand-written",
            Variant::Typed => "A typed",
            Variant::Layer => "B layer",
        }
    }
}

/// Request data shared by every variant, built once.
struct Fixtures {
    large_task: Task,
    /// The large request as proto3 JSON, about 45 KB.
    large_body: Bytes,
}

/// One variant wired to the shared agent channel.
#[derive(Clone)]
struct Subject {
    variant: Variant,
    client: Client<Channel>,
    /// Unused by `Direct`.
    app: Router,
    fixtures: Arc<Fixtures>,
}

impl Subject {
    /// Makes one request and returns the response body. Panics unless the status is 200.
    /// `Direct` only serialises its reply when `keep_body` is set, because that is validation
    /// work and not part of the variant under test.
    async fn call(&self, workload: Workload, keep_body: bool) -> Bytes {
        if self.variant == Variant::Direct {
            return self.call_direct(workload, keep_body).await;
        }
        let request = match workload {
            Workload::Small => Request::builder()
                .method(Method::GET)
                .uri(SMALL_PATH)
                .body(Body::empty()),
            Workload::Large => Request::builder()
                .method(Method::POST)
                .uri(LARGE_PATH)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(self.fixtures.large_body.clone())),
        }
        .expect("valid request");
        let response = self.app.clone().oneshot(request).await.expect("infallible");
        let status = response.status();
        let body = response
            .into_body()
            .collect()
            .await
            .expect("response body")
            .to_bytes();
        assert_eq!(
            status,
            StatusCode::OK,
            "{}: {}",
            self.variant.label(),
            String::from_utf8_lossy(&body)
        );
        body
    }

    async fn call_direct(&self, workload: Workload, keep_body: bool) -> Bytes {
        let mut client = self.client.clone();
        let body = match workload {
            Workload::Small => {
                let request = GetAgentRequest {
                    agent_id: "a1".into(),
                    ..Default::default()
                };
                let reply = client
                    .get_agent(request)
                    .await
                    .expect("get_agent")
                    .into_inner();
                keep_body.then(|| serde_json::to_vec(&reply).expect("json"))
            }
            Workload::Large => {
                let request = RunTaskRequest {
                    task_id: "t9".into(),
                    inline_task: Some(self.fixtures.large_task.clone()),
                };
                let reply = client
                    .run_task(request)
                    .await
                    .expect("run_task")
                    .into_inner();
                keep_body.then(|| serde_json::to_vec(&reply).expect("json"))
            }
        };
        Bytes::from(body.unwrap_or_default())
    }
}

fn fixtures() -> Fixtures {
    let tags: Vec<String> = (0..TAG_COUNT)
        .map(|i| format!("tag-{i:05}-abcdefghij"))
        .collect();
    let large_task = Task {
        title: "bench".into(),
        tags,
        ..Default::default()
    };
    let body = serde_json::to_vec(&RunTaskRequest {
        task_id: "t9".into(),
        inline_task: Some(large_task.clone()),
    })
    .expect("json");
    Fixtures {
        large_task,
        large_body: Bytes::from(body),
    }
}

fn to_http(status: Status) -> (StatusCode, String) {
    (StatusCode::BAD_GATEWAY, status.to_string())
}

/// Hand-written axum handlers: extract, build the request struct, call the client, return JSON.
fn hand_written(client: Client<Channel>) -> Router {
    let get_client = client.clone();
    Router::new()
        .route(
            "/v1/agents/{agent_id}",
            get(move |Path(agent_id): Path<String>| {
                let mut client = get_client.clone();
                async move {
                    let request = GetAgentRequest {
                        agent_id,
                        ..Default::default()
                    };
                    let reply = client.get_agent(request).await.map_err(to_http)?;
                    Ok::<_, (StatusCode, String)>(Json(reply.into_inner()))
                }
            }),
        )
        .route(
            "/v1/tasks:run",
            post(move |Json(request): Json<RunTaskRequest>| {
                let mut client = client.clone();
                async move {
                    let reply = client.run_task(request).await.map_err(to_http)?;
                    Ok::<_, (StatusCode, String)>(Json(reply.into_inner()))
                }
            }),
        )
}

/// Architecture A, built the same way as `tests/arch_a_typed.rs`, with no timeout.
fn typed(client: Client<Channel>) -> Router {
    let options = GatewayOptions::default();
    Router::new()
        .route(
            "/v1/agents/{agent_id}",
            get_service(unary(client.clone(), Client::get_agent).options(options.clone())),
        )
        .route(
            "/v1/tasks:run",
            post_service(unary(client, Client::run_task).options(options)),
        )
}

/// Architecture B, built the same way as `tests/arch_b_layer.rs`, with no timeout.
fn layer(channel: Channel) -> Router {
    let transcoder = Transcoder::new(FILE_DESCRIPTOR_SET)
        .expect("descriptors")
        .options(GatewayOptions::default())
        .map_unannotated(true);
    let gateway = ServiceBuilder::new()
        .layer(transcoder.layer().expect("layer"))
        .service(channel);
    Router::new().fallback_service(gateway)
}

fn build_subject(variant: Variant, channel: &Channel, fixtures: &Arc<Fixtures>) -> Subject {
    let client = Client::new(channel.clone());
    let app = match variant {
        Variant::Direct => Router::new(),
        Variant::HandWritten => hand_written(client.clone()),
        Variant::Typed => typed(client.clone()),
        Variant::Layer => layer(channel.clone()),
    };
    Subject {
        variant,
        client,
        app,
        fixtures: Arc::clone(fixtures),
    }
}

/// Checks each variant answers with the same body before anything is timed.
async fn validate(subjects: &[Subject]) {
    for workload in Workload::ALL {
        let mut first: Option<serde_json::Value> = None;
        for subject in subjects {
            let body = subject.call(workload, true).await;
            let value: serde_json::Value = serde_json::from_slice(&body).expect("json body");
            match workload {
                Workload::Small => assert_eq!(value["agentId"], "a1", "{value}"),
                Workload::Large => {
                    assert_eq!(value["task"]["taskId"], "t9", "{value}");
                    assert_eq!(
                        value["task"]["tags"].as_array().map(Vec::len),
                        Some(TAG_COUNT),
                        "{value}"
                    );
                }
            }
            // The layer renders `createdAt` as `...Z` and the typed variants as `...+00:00`.
            // Both are valid RFC 3339, so that one field is left out of the comparison.
            let mut comparable = value.clone();
            if let Some(object) = comparable.as_object_mut() {
                object.remove("createdAt");
            }
            match &first {
                None => {
                    println!(
                        "validated {}: {} response bytes",
                        workload.label(),
                        body.len()
                    );
                    first = Some(comparable);
                }
                Some(expected) => assert_eq!(
                    &comparable,
                    expected,
                    "{} differs from the other variants",
                    subject.variant.label()
                ),
            }
        }
    }
}

struct Sample {
    p50_us: f64,
    p99_us: f64,
    rps: f64,
}

fn percentile(sorted: &[f64], quantile: f64) -> f64 {
    if sorted.is_empty() {
        return f64::NAN;
    }
    let rank = (quantile * sorted.len() as f64).ceil() as usize;
    sorted[rank.clamp(1, sorted.len()) - 1]
}

/// Sequential calls for `duration`, returning each latency in microseconds.
async fn run_sequential(subject: &Subject, workload: Workload, duration: Duration) -> Vec<f64> {
    let end = Instant::now() + duration;
    let mut latencies = Vec::new();
    while Instant::now() < end {
        let start = Instant::now();
        subject.call(workload, false).await;
        latencies.push(start.elapsed().as_secs_f64() * 1e6);
    }
    latencies
}

/// `CONCURRENCY` workers for `duration`. Returns completed requests and the wall time taken,
/// including the requests in flight when the deadline passed.
async fn run_concurrent(
    subject: &Subject,
    workload: Workload,
    duration: Duration,
) -> (u64, Duration) {
    let start = Instant::now();
    let end = start + duration;
    let workers: Vec<_> = (0..CONCURRENCY)
        .map(|_| {
            let subject = subject.clone();
            tokio::spawn(async move {
                let mut done = 0u64;
                while Instant::now() < end {
                    subject.call(workload, false).await;
                    done += 1;
                }
                done
            })
        })
        .collect();
    let mut total = 0;
    for worker in workers {
        total += worker.await.expect("worker");
    }
    (total, start.elapsed())
}

async fn measure(subject: &Subject, workload: Workload) -> Sample {
    run_concurrent(subject, workload, WARMUP).await;
    let mut latencies = run_sequential(subject, workload, MEASURE).await;
    latencies.sort_unstable_by(f64::total_cmp);
    let (count, elapsed) = run_concurrent(subject, workload, MEASURE).await;
    Sample {
        p50_us: percentile(&latencies, 0.50),
        p99_us: percentile(&latencies, 0.99),
        rps: count as f64 / elapsed.as_secs_f64(),
    }
}

fn median(mut values: Vec<f64>) -> f64 {
    values.sort_by(f64::total_cmp);
    values[values.len() / 2]
}

async fn run() {
    let started = Instant::now();
    let channel = agent::channel().await;
    let fixtures = Arc::new(fixtures());
    let subjects: Vec<Subject> = Variant::ALL
        .iter()
        .map(|&variant| build_subject(variant, &channel, &fixtures))
        .collect();
    validate(&subjects).await;

    // samples[workload][variant] holds one sample per round.
    let mut samples: Vec<Vec<Vec<Sample>>> = (0..Workload::ALL.len())
        .map(|_| (0..subjects.len()).map(|_| Vec::new()).collect())
        .collect();
    for round in 0..ROUNDS {
        for offset in 0..subjects.len() {
            let index = (round + offset) % subjects.len();
            for (w, &workload) in Workload::ALL.iter().enumerate() {
                let sample = measure(&subjects[index], workload).await;
                samples[w][index].push(sample);
            }
        }
    }

    println!(
        "| Workload | Variant | p50 (µs) | p99 (µs) | req/s @ c=64 | req/s range (3 rounds) |"
    );
    println!("|---|---|---:|---:|---:|---:|");
    for (w, &workload) in Workload::ALL.iter().enumerate() {
        for (v, subject) in subjects.iter().enumerate() {
            let rounds = &samples[w][v];
            let p50 = median(rounds.iter().map(|s| s.p50_us).collect());
            let p99 = median(rounds.iter().map(|s| s.p99_us).collect());
            let rps: Vec<f64> = rounds.iter().map(|s| s.rps).collect();
            let low = rps.iter().copied().fold(f64::INFINITY, f64::min);
            let high = rps.iter().copied().fold(f64::NEG_INFINITY, f64::max);
            let rps = median(rps);
            println!(
                "| {} | {} | {:.0} | {:.0} | {:.0} | {:.0}–{:.0} |",
                workload.label(),
                subject.variant.label(),
                p50,
                p99,
                rps,
                low,
                high
            );
        }
    }
    println!("\ntotal wall time: {:.1}s", started.elapsed().as_secs_f64());
}

fn main() {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("tokio runtime");
    runtime.block_on(run());
}
