//! Speaks plain gRPC to the demo agent, so a suite failure can be blamed on the gateway.
use conformance::agent::{self, CREATED_AT_SECONDS, TOTAL_RUNS};
use demo_proto::v1::{
    CreateTaskRequest, Event, GetAgentRequest, ListTasksRequest, PingRequest, RunTaskRequest,
    StreamEventsRequest, Task, TaskFilter, TaskState, View,
    agent_service_client::AgentServiceClient,
};
use tonic::{Code, Request, Status, transport::Channel};

async fn client() -> AgentServiceClient<Channel> {
    AgentServiceClient::new(agent::channel().await)
}

fn get(agent_id: &str) -> GetAgentRequest {
    GetAgentRequest {
        agent_id: agent_id.into(),
        ..Default::default()
    }
}

#[track_caller]
fn assert_status(status: Status, code: Code, message: &str) {
    assert_eq!((status.code(), status.message()), (code, message));
}

#[tokio::test]
async fn get_agent() {
    let mut client = client().await;
    let agent = client.get_agent(get("a1")).await.unwrap().into_inner();
    assert_eq!(agent.agent_id, "a1");
    assert_eq!(agent.display_name, "VIEW_UNSPECIFIED");
    assert_eq!(agent.total_runs, TOTAL_RUNS);
    assert_eq!(agent.created_at.unwrap().seconds, CREATED_AT_SECONDS);
    assert!(agent.labels.is_empty());

    let mut request = get("a1");
    request.set_view(View::Full);
    request.include_labels = true;
    let agent = client.get_agent(request).await.unwrap().into_inner();
    assert_eq!(agent.display_name, "VIEW_FULL");
    assert_eq!(agent.labels["env"], "demo");
    assert_eq!(agent.labels.len(), 1);
}

#[tokio::test]
async fn get_agent_errors() {
    let mut client = client().await;
    let status = client.get_agent(get("missing")).await.unwrap_err();
    assert_status(status, Code::NotFound, "agent missing not found");
    let status = client.get_agent(get("weird")).await.unwrap_err();
    assert_status(status, Code::Unavailable, "try later");
    let status = client.get_agent(get("secret")).await.unwrap_err();
    assert_status(
        status,
        Code::Unauthenticated,
        "missing or invalid bearer token",
    );

    let mut request = Request::new(get("secret"));
    request
        .metadata_mut()
        .insert("authorization", "Bearer t0ken".parse().unwrap());
    client.get_agent(request).await.unwrap();
}

#[tokio::test]
async fn slow_agent_outlasts_the_gateway_timeout() {
    let mut client = client().await;
    let call = client.get_agent(get("slow"));
    let outcome = tokio::time::timeout(std::time::Duration::from_millis(1100), call).await;
    assert!(outcome.is_err());
}

#[tokio::test]
async fn list_tasks_echoes_the_request() {
    let request = ListTasksRequest {
        agent_id: "a1".into(),
        page_size: 5,
        tags: vec!["x".into(), "y".into()],
        filter: Some(TaskFilter {
            state: TaskState::Done.into(),
            min_priority: 7,
        }),
    };
    let response = client().await.list_tasks(request.clone()).await.unwrap();
    let response = response.into_inner();
    assert_eq!(response.echo, Some(request));
    assert_eq!(response.tasks.len(), 1);
    assert_eq!(response.tasks[0].task_id, "t1");
    assert_eq!(response.tasks[0].title, "first");
}

#[tokio::test]
async fn create_task() {
    let mut client = client().await;
    let task = Task {
        title: "build".into(),
        priority: 3,
        ..Default::default()
    };
    let request = CreateTaskRequest {
        agent_id: "a1".into(),
        task: Some(task),
        dry_run: true,
    };
    let created = client.create_task(request).await.unwrap().into_inner();
    assert_eq!(created.task_id, "a1/new");
    assert_eq!(created.state(), TaskState::Pending);
    assert_eq!((created.title.as_str(), created.priority), ("build", 3));

    for task in [None, Some(Task::default())] {
        let request = CreateTaskRequest {
            agent_id: "a1".into(),
            task,
            dry_run: false,
        };
        let status = client.create_task(request).await.unwrap_err();
        assert_status(status, Code::InvalidArgument, "title is required");
    }
}

#[tokio::test]
async fn run_task_reports_metadata() {
    let mut request = Request::new(RunTaskRequest {
        task_id: "t9".into(),
        inline_task: Some(Task {
            title: "x".into(),
            ..Default::default()
        }),
    });
    request
        .metadata_mut()
        .insert("x-request-id", "req-1".parse().unwrap());
    let response = client().await.run_task(request).await.unwrap().into_inner();
    let task = response.task.unwrap();
    assert_eq!((task.task_id.as_str(), task.title.as_str()), ("t9", "x"));
    assert_eq!(task.state(), TaskState::Done);
    assert_eq!(response.seen_metadata["x-request-id"], "req-1");
}

async fn events(count: i32, fail_after: i32) -> (Vec<Event>, Option<Status>) {
    let request = StreamEventsRequest {
        agent_id: "a1".into(),
        count,
        fail_after,
    };
    let response = client().await.stream_events(request).await.unwrap();
    let mut stream = response.into_inner();
    let mut events = Vec::new();
    loop {
        match stream.message().await {
            Ok(Some(event)) => events.push(event),
            Ok(None) => return (events, None),
            Err(status) => return (events, Some(status)),
        }
    }
}

#[tokio::test]
async fn stream_events() {
    let (got, error) = events(3, 0).await;
    let got: Vec<_> = got.iter().map(|e| (e.seq, e.text.as_str())).collect();
    assert_eq!(got, [(1, "a1"), (2, "a1"), (3, "a1")]);
    assert!(error.is_none());

    let (got, error) = events(5, 2).await;
    assert_eq!(got.len(), 2);
    assert_status(error.unwrap(), Code::Internal, "agent crashed");
}

#[tokio::test]
async fn ping() {
    let request = PingRequest {
        message: "hi".into(),
    };
    let response = client().await.ping(request).await.unwrap();
    assert_eq!(response.into_inner().message, "hi");
}
