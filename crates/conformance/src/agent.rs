//! A scripted `AgentService`: special ids and fields trigger the failure modes under test.
use std::{net::SocketAddr, pin::Pin, time::Duration};

use demo_proto::v1::{
    Agent, CreateTaskRequest, Event, GetAgentRequest, ListTasksRequest, ListTasksResponse,
    PingRequest, PingResponse, RunTaskRequest, RunTaskResponse, StreamEventsRequest, Task,
    TaskState, View,
    agent_service_server::{AgentService, AgentServiceServer},
};
use futures_util::Stream;
use tokio::net::TcpListener;
use tonic::{
    Request, Response, Status,
    metadata::KeyAndValueRef,
    transport::{Channel, Server, server::TcpIncoming},
};

/// 2^53 + 1: not representable as a JSON number without loss.
pub const TOTAL_RUNS: i64 = 9_007_199_254_740_993;
/// 2024-01-02T03:04:05Z.
pub const CREATED_AT_SECONDS: i64 = 1_704_164_645;

#[derive(Clone, Copy, Debug, Default)]
pub struct DemoAgent;

impl DemoAgent {
    pub fn into_server(self) -> AgentServiceServer<Self> {
        AgentServiceServer::new(self)
    }
}

/// Serves a [`DemoAgent`] on an ephemeral port for as long as the current runtime lives.
pub async fn spawn_agent() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind demo agent");
    let addr = listener.local_addr().expect("demo agent address");
    let server = Server::builder()
        .add_service(DemoAgent.into_server())
        .serve_with_incoming(TcpIncoming::from(listener).with_nodelay(Some(true)));
    tokio::spawn(async move { server.await.expect("demo agent failed") });
    addr
}

/// Spawns a fresh agent and connects to it.
pub async fn channel() -> Channel {
    let addr = spawn_agent().await;
    Channel::from_shared(format!("http://{addr}"))
        .expect("valid uri")
        .connect()
        .await
        .expect("connect to demo agent")
}

#[tonic::async_trait]
impl AgentService for DemoAgent {
    async fn get_agent(
        &self,
        request: Request<GetAgentRequest>,
    ) -> Result<Response<Agent>, Status> {
        let authorized = request
            .metadata()
            .get("authorization")
            .is_some_and(|v| v == "Bearer t0ken");
        let request = request.into_inner();
        match request.agent_id.as_str() {
            "missing" => return Err(Status::not_found("agent missing not found")),
            "secret" if !authorized => {
                return Err(Status::unauthenticated("missing or invalid bearer token"));
            }
            "slow" => tokio::time::sleep(Duration::from_secs(5)).await,
            "weird" => return Err(Status::unavailable("try later")),
            _ => {}
        }
        let view =
            View::try_from(request.view).map_err(|_| Status::invalid_argument("unknown view"))?;
        let labels = request
            .include_labels
            .then(|| ("env".to_owned(), "demo".to_owned()));
        Ok(Response::new(Agent {
            agent_id: request.agent_id,
            display_name: view.as_str_name().to_owned(),
            total_runs: TOTAL_RUNS,
            created_at: Some(pbjson_types::Timestamp {
                seconds: CREATED_AT_SECONDS,
                nanos: 0,
            }),
            labels: labels.into_iter().collect(),
        }))
    }

    async fn list_tasks(
        &self,
        request: Request<ListTasksRequest>,
    ) -> Result<Response<ListTasksResponse>, Status> {
        let task = Task {
            task_id: "t1".into(),
            title: "first".into(),
            ..Task::default()
        };
        Ok(Response::new(ListTasksResponse {
            tasks: vec![task],
            echo: Some(request.into_inner()),
        }))
    }

    async fn create_task(
        &self,
        request: Request<CreateTaskRequest>,
    ) -> Result<Response<Task>, Status> {
        let CreateTaskRequest { agent_id, task, .. } = request.into_inner();
        let mut task = task
            .filter(|t| !t.title.is_empty())
            .ok_or_else(|| Status::invalid_argument("title is required"))?;
        task.task_id = format!("{agent_id}/new");
        task.set_state(TaskState::Pending);
        Ok(Response::new(task))
    }

    async fn run_task(
        &self,
        request: Request<RunTaskRequest>,
    ) -> Result<Response<RunTaskResponse>, Status> {
        let mut seen_metadata: std::collections::HashMap<_, _> = request
            .metadata()
            .iter()
            .filter_map(|entry| match entry {
                KeyAndValueRef::Ascii(key, value) => {
                    Some((key.as_str().to_owned(), value.to_str().ok()?.to_owned()))
                }
                KeyAndValueRef::Binary(..) => None,
            })
            .collect();
        // Shows which replica answered when testing load balancing in Kubernetes.
        if let Ok(pod) = std::env::var("POD_NAME") {
            seen_metadata.insert("served-by".into(), pod);
        }
        let request = request.into_inner();
        let mut task = request.inline_task.unwrap_or_default();
        task.task_id = request.task_id;
        task.set_state(TaskState::Done);
        Ok(Response::new(RunTaskResponse {
            task: Some(task),
            seen_metadata,
        }))
    }

    type StreamEventsStream = Pin<Box<dyn Stream<Item = Result<Event, Status>> + Send>>;

    async fn stream_events(
        &self,
        request: Request<StreamEventsRequest>,
    ) -> Result<Response<Self::StreamEventsStream>, Status> {
        let StreamEventsRequest {
            agent_id,
            count,
            fail_after,
        } = request.into_inner();
        // The failure only happens if the stream actually gets that far.
        let fails = fail_after > 0 && fail_after <= count;
        let last = if fails { fail_after } else { count };
        let events = (1..=last).map(move |seq| {
            Ok(Event {
                seq,
                text: agent_id.clone(),
            })
        });
        let failure = fails.then(|| Err(Status::internal("agent crashed")));
        Ok(Response::new(Box::pin(tokio_stream::iter(
            events.chain(failure),
        ))))
    }

    async fn ping(&self, request: Request<PingRequest>) -> Result<Response<PingResponse>, Status> {
        Ok(Response::new(PingResponse {
            message: request.into_inner().message,
        }))
    }
}
