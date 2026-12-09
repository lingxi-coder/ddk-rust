use ddk_agent::{
    Agent, AgentError, AgentEvent, CancellationToken, HandleError, OutputEvent, OutputStream,
    OutputTurnScope, RunInput, SessionId, ShutdownReport, TurnOutcome,
};
use futures_util::{FutureExt, StreamExt};
use harness_runtime::{
    ConversationMessage, CostSnapshot, HarnessBuilder, LifecycleService, SessionService,
};
use lingxi_core::types::{ContentBlock, MessageId, ToolUseId, utf16_json::Utf16JsonProjection};
use std::convert::Infallible;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;
use tokio::sync::{Mutex, Notify, mpsc};

const DEADLINE: Duration = Duration::from_secs(5);

struct ScriptedSession {
    id: SessionId,
    output: Arc<dyn OutputStream>,
    transcript: Mutex<Vec<ConversationMessage>>,
    submitted: mpsc::UnboundedSender<RunInput>,
    active: AtomicBool,
    cancelled: Notify,
    finish_cleanup: Notify,
    tool_ready: Notify,
    tool_runs: AtomicUsize,
    transcript_reads: AtomicUsize,
}

impl ScriptedSession {
    async fn append_assistant(&self, text: &str) -> MessageId {
        let id = MessageId::new();
        self.transcript
            .lock()
            .await
            .push(ConversationMessage::Assistant {
                id,
                content: vec![ContentBlock::Text {
                    text: text.to_owned(),
                    citations: None,
                }],
                stop_reason: Some("end_turn".into()),
                resumable: None,
                per_turn_effort: None,
            });
        id
    }

    async fn run_script(&self, prompt: &str, cancel: CancellationToken) -> TurnOutcome {
        match prompt {
            "silent" => return TurnOutcome::EndTurn,
            "limit" => return TurnOutcome::MaxTurns,
            "cancel" => {
                self.output.emit_text(&"working".into()).await;
                cancel.cancelled().await;
                self.cancelled.notify_one();
                self.finish_cleanup.notified().await;
                return TurnOutcome::Cancelled;
            }
            "tool" | "burst" => {
                if prompt == "burst" {
                    for _ in 0..128 {
                        self.output.emit_live_text("文", None).await;
                    }
                }
                let id = ToolUseId::from("tool-use-1");
                let input = Utf16JsonProjection::from("test input");
                let result = Utf16JsonProjection::from("test result");
                tokio::spawn({
                    let output = Arc::clone(&self.output);
                    let id = id.clone();
                    OutputTurnScope::run(OutputTurnScope::current(), async move {
                        output.emit_tool_call(&id, "lookup", &input).await;
                    })
                })
                .await
                .unwrap();
                self.tool_ready.notify_one();
                self.output
                    .emit_tool_result(&id, "lookup", &result, &result, None)
                    .await;
            }
            "overflow" => {
                self.output
                    .emit_live_text(&"文".repeat(300_000), None)
                    .await;
                return if cancel.is_cancelled() {
                    TurnOutcome::Cancelled
                } else {
                    TurnOutcome::MaxTurns
                };
            }
            "effect" => {
                self.tool_runs.fetch_add(1, Ordering::SeqCst);
                cancel.cancelled().await;
                return TurnOutcome::Cancelled;
            }
            "progress" => {
                for _ in 0..12 {
                    self.output.note_model_activity();
                    tokio::time::sleep(Duration::from_millis(40)).await;
                }
            }
            "terminal" => {
                self.output
                    .emit_terminal_api_error(Some(503), "api_error", "stop")
                    .await;
                return TurnOutcome::EndTurn;
            }
            _ => {}
        }
        let reply = format!("reply to {prompt}");
        let id = self.append_assistant(&reply).await;
        if prompt == "filtered" {
            let display = Utf16JsonProjection::from("display override");
            self.output
                .observe_assistant_display_text(&id, &display)
                .await;
            self.output.emit_text(&display).await;
        } else {
            self.output.emit_text(&reply.as_str().into()).await;
        }
        self.output.emit_assistant_message_identity(&id).await;
        if prompt == "retracted" {
            self.output.emit_message_retracted(&id).await;
        }
        self.output
            .emit_end_turn("end_turn", &self.cost().await)
            .await;
        TurnOutcome::EndTurn
    }
}

#[async_trait::async_trait]
impl SessionService for ScriptedSession {
    async fn run(
        &self,
        input: RunInput,
        cancel: CancellationToken,
    ) -> Result<TurnOutcome, HandleError> {
        assert!(!self.active.swap(true, Ordering::SeqCst));
        let _ = self.submitted.send(input.clone());
        let outcome = self.run_script(&input.prompt, cancel).await;
        self.active.store(false, Ordering::SeqCst);
        Ok(outcome)
    }

    async fn session_id(&self) -> SessionId {
        self.id
    }

    async fn transcript(&self) -> Vec<ConversationMessage> {
        self.transcript_reads.fetch_add(1, Ordering::SeqCst);
        self.transcript.lock().await.clone()
    }

    async fn assistant_text(&self, id: MessageId) -> Option<String> {
        self.transcript
            .lock()
            .await
            .iter()
            .rev()
            .find(|message| message.id() == id)
            .map(ConversationMessage::text_content)
    }

    async fn cost(&self) -> CostSnapshot {
        CostSnapshot {
            session_id: self.id,
            ..CostSnapshot::default()
        }
    }
}

#[async_trait::async_trait]
impl LifecycleService for ScriptedSession {
    async fn shutdown(&self) -> ShutdownReport {
        assert!(!self.active.load(Ordering::SeqCst));
        ShutdownReport {
            complete: true,
            ..ShutdownReport::default()
        }
    }
}

async fn agent(
    name: &str,
) -> (
    Agent,
    Arc<ScriptedSession>,
    mpsc::UnboundedReceiver<RunInput>,
) {
    let (submitted, received) = mpsc::unbounded_channel();
    let mut service = None;
    let agent = Agent::builder(name)
        .description("Scripted host for DDK integration tests")
        .build(|output| {
            let session = Arc::new(ScriptedSession {
                id: SessionId::new(),
                output,
                transcript: Mutex::new(Vec::new()),
                submitted,
                active: AtomicBool::new(false),
                cancelled: Notify::new(),
                finish_cleanup: Notify::new(),
                tool_ready: Notify::new(),
                tool_runs: AtomicUsize::new(0),
                transcript_reads: AtomicUsize::new(0),
            });
            service = Some(Arc::clone(&session));
            std::future::ready(Ok::<_, Infallible>(
                HarnessBuilder::new(session.clone(), session).build(),
            ))
        })
        .await
        .unwrap();
    (agent, service.unwrap(), received)
}

fn input(prompt: &str) -> RunInput {
    RunInput {
        prompt: prompt.into(),
        ..RunInput::default()
    }
}

#[tokio::test]
async fn invocation_uses_only_this_sessions_accepted_reply() {
    let (agent, session, mut received) = agent("reporter").await;
    let token = CancellationToken::new();
    let mut request = input("你好 👋");
    request.images.push(PathBuf::from("frame.png"));

    let first = agent.invoke(request, token.clone()).await.unwrap();
    assert_eq!(first.session_id, session.id);
    assert_eq!(first.reply.as_deref(), Some("reply to 你好 👋"));
    let forwarded = received.try_recv().unwrap();
    assert_eq!(forwarded.prompt, "你好 👋");
    assert_eq!(forwarded.images, [PathBuf::from("frame.png")]);
    assert_eq!(agent.name(), "reporter");

    let second = agent.invoke(input("silent"), token.clone()).await.unwrap();
    assert_eq!(second.session_id, first.session_id);
    assert_eq!(second.reply, None);
    let third = agent
        .invoke(input("filtered"), token.clone())
        .await
        .unwrap();
    assert_eq!(third.reply.as_deref(), Some("display override"));
    let retracted = agent
        .invoke(input("retracted"), token.clone())
        .await
        .unwrap();
    assert_eq!(retracted.reply, None);
    let limited = agent.invoke(input("limit"), token).await.unwrap();
    assert_eq!(limited.outcome, TurnOutcome::MaxTurns);
    assert_eq!(limited.reply, None);
    assert_eq!(session.transcript_reads.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn stream_correlates_tool_events_and_completion_to_one_turn() {
    let (agent, session, mut received) = agent("tool-user").await;
    let stream = agent.stream(input("tool"), CancellationToken::new());
    assert!(received.try_recv().is_err());
    let events = tokio::time::timeout(DEADLINE, stream.collect::<Vec<_>>())
        .await
        .unwrap();
    let events = events.into_iter().collect::<Result<Vec<_>, _>>().unwrap();
    let outputs: Vec<_> = events
        .iter()
        .filter_map(|event| match event {
            AgentEvent::Output(event) => Some(event.as_ref()),
            AgentEvent::Finished(_) => None,
        })
        .collect();
    assert!(matches!(
        outputs.as_slice(),
        [OutputEvent::ToolCall { id: call_id, .. }, OutputEvent::ToolResult { id: result_id, .. },
         OutputEvent::Text { .. }, OutputEvent::MessageIdentity { .. }, OutputEvent::EndTurn { .. }]
        if call_id == result_id
    ));
    assert!(matches!(
        events.last(),
        Some(AgentEvent::Finished(turn))
            if turn.session_id == session.id && turn.reply.as_deref() == Some("reply to tool")
    ));
    assert_eq!(received.try_recv().unwrap().prompt, "tool");
    assert!(received.try_recv().is_err());
}

#[tokio::test]
async fn dropping_stream_cancels_turn_without_cancelling_the_host_token() {
    let (agent, session, _) = agent("worker").await;
    let agent = Arc::new(agent);
    let parent = CancellationToken::new();
    let mut events = agent.stream(input("cancel"), parent.clone());
    let first = tokio::time::timeout(DEADLINE, events.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert!(
        matches!(first, AgentEvent::Output(event) if matches!(*event, OutputEvent::Text { .. }))
    );
    drop(events);
    tokio::time::timeout(DEADLINE, session.cancelled.notified())
        .await
        .unwrap();
    assert!(!parent.is_cancelled());

    let next = tokio::spawn({
        let agent = Arc::clone(&agent);
        async move { agent.invoke(input("next"), parent).await }
    });
    session.finish_cleanup.notify_one();
    let next = tokio::time::timeout(DEADLINE, next)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(next.reply.as_deref(), Some("reply to next"));
    assert!(agent.shutdown().await.complete);
    assert!(matches!(
        agent
            .invoke(input("already closed"), CancellationToken::new())
            .await,
        Err(AgentError::ShuttingDown)
    ));
}

#[tokio::test]
async fn cancellation_before_admission_and_terminal_failure_stay_distinct() {
    let (agent, _, mut received) = agent("worker").await;
    let token = CancellationToken::new();
    token.cancel();
    assert!(matches!(
        agent.invoke(input("unadmitted"), token).await,
        Err(AgentError::CancelledBeforeStart)
    ));
    assert!(received.try_recv().is_err());
    assert!(matches!(
        agent.invoke(input("terminal"), CancellationToken::new()).await,
        Err(AgentError::TerminalModel(reason)) if reason == "api_error"
    ));
}

#[tokio::test]
async fn slow_stream_reader_does_not_block_tool_dispatch() {
    let (agent, session, _) = agent("worker").await;
    let mut stream = agent.stream(input("burst"), CancellationToken::new());
    let first = tokio::time::timeout(DEADLINE, stream.next())
        .await
        .unwrap()
        .unwrap();
    tokio::time::timeout(DEADLINE, session.tool_ready.notified())
        .await
        .unwrap();

    let mut text_before_tool = Vec::new();
    let mut saw_tool = false;
    let mut saw_result = false;
    let mut saw_completion = false;
    let rest = tokio::time::timeout(DEADLINE, stream.collect::<Vec<_>>())
        .await
        .unwrap();
    for event in std::iter::once(first).chain(rest) {
        match event.unwrap() {
            AgentEvent::Output(event) => match *event {
                OutputEvent::Text { text } if !saw_tool => {
                    text_before_tool.extend(text.string_units("").unwrap());
                }
                OutputEvent::ToolCall { .. } => saw_tool = true,
                OutputEvent::ToolResult { .. } => {
                    assert!(saw_tool);
                    saw_result = true;
                }
                _ => {}
            },
            AgentEvent::Finished(_) => {
                assert!(saw_result);
                saw_completion = true;
            }
        }
    }
    assert_eq!(
        text_before_tool,
        "文".repeat(128).encode_utf16().collect::<Vec<_>>()
    );
    assert!(saw_completion);
}

#[tokio::test]
async fn stream_reports_overflow_and_admission_is_bounded() {
    let (agent, session, _) = agent("worker").await;
    let token = CancellationToken::new();
    let mut overflow = agent.stream(input("overflow"), token.clone());
    let overflow_result = tokio::time::timeout(DEADLINE, overflow.next())
        .await
        .unwrap();
    assert!(matches!(
        overflow_result,
        Some(Err(AgentError::OutputBackpressure))
    ));
    assert!(!token.is_cancelled());

    let mut active = agent.stream(input("cancel"), token.clone());
    tokio::time::timeout(DEADLINE, active.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    let mut queued = Vec::new();
    for _ in 0..8 {
        let mut stream = agent.stream(input("queued"), token.clone());
        assert!(stream.next().now_or_never().is_none());
        queued.push(stream);
    }
    assert!(matches!(
        agent.invoke(input("extra"), token).await,
        Err(AgentError::Busy)
    ));
    drop(queued);
    drop(active);
    tokio::time::timeout(DEADLINE, session.cancelled.notified())
        .await
        .unwrap();
    session.finish_cleanup.notify_one();
    assert!(
        tokio::time::timeout(DEADLINE, agent.shutdown())
            .await
            .unwrap()
            .complete
    );
}

#[cfg(feature = "graph")]
#[tokio::test]
async fn graph_sequences_agent_replies_and_rejects_non_text_input() {
    use data_graph::{DataGraph, END, ExecutionConfig, START, State};
    use ddk_agent::AgentNode;
    use serde_json::json;

    let (first, first_session, mut first_calls) = agent("draft").await;
    let (second, second_session, mut second_calls) = agent("review").await;
    assert_ne!(first_session.id, second_session.id);
    let graph = DataGraph::builder("draft-and-review")
        .channels(&["prompt", "draft", "reply"])
        .node(AgentNode::new("draft", Arc::new(first), "prompt", "draft"))
        .node(AgentNode::new("review", Arc::new(second), "draft", "reply"))
        .edge(START, "draft")
        .edge("draft", "review")
        .edge("review", END)
        .build()
        .unwrap();

    let state = State::from([("prompt".into(), json!("tea"))]);
    let result = graph
        .invoke(state, ExecutionConfig::new("workflow-1"))
        .await
        .unwrap();
    assert_eq!(result["reply"], json!("reply to reply to tea"));
    assert_eq!(first_calls.try_recv().unwrap().prompt, "tea");
    assert_eq!(second_calls.try_recv().unwrap().prompt, "reply to tea");

    let state = State::from([("prompt".into(), json!(7))]);
    let failure = graph
        .invoke(state, ExecutionConfig::new("workflow-2"))
        .await
        .unwrap_err();
    assert!(
        failure
            .to_string()
            .contains("expected text in input channel 'prompt'")
    );
    assert!(first_calls.try_recv().is_err());
    assert!(second_calls.try_recv().is_err());
}

#[cfg(feature = "graph")]
#[tokio::test]
async fn governed_agent_node_submits_the_prompt_the_host_approved() {
    use data_graph::{
        ApprovalDecision, ApprovalRequest, DataGraph, END, ExecutionConfig, GovernedNode,
        InMemoryActionLedger, MemoryCheckpointer, NodeApproval, START, State,
    };
    use ddk_agent::AgentNode;
    use serde_json::{Value, json};

    struct HostApproval;

    #[async_trait::async_trait]
    impl NodeApproval for HostApproval {
        async fn decide(
            &self,
            request: &ApprovalRequest,
            _answer: Option<&Value>,
        ) -> data_graph::Result<ApprovalDecision> {
            assert_eq!(request.args, json!("proposed prompt"));
            Ok(ApprovalDecision::Execute {
                args: json!("approved prompt"),
            })
        }
    }

    let (agent, _, mut calls) = agent("review").await;
    let graph = DataGraph::builder("governed-review")
        .channels(&["prompt", "reply"])
        .node(AgentNode::new("review", Arc::new(agent), "prompt", "reply"))
        .checkpointer(MemoryCheckpointer::new())
        .governed_node("review", GovernedNode::new().with_approval())
        .edge(START, "review")
        .edge("review", END)
        .build()
        .unwrap();
    let config = ExecutionConfig::new("governed-workflow")
        .with_action_ledger(Arc::new(InMemoryActionLedger::new()))
        .with_approval(Arc::new(HostApproval));
    let state = State::from([("prompt".into(), json!("proposed prompt"))]);
    let result = graph.invoke(state, config).await.unwrap();
    assert_eq!(result["reply"], json!("reply to approved prompt"));
    assert_eq!(calls.try_recv().unwrap().prompt, "approved prompt");
    assert!(calls.try_recv().is_err());
}

#[cfg(feature = "graph")]
#[tokio::test]
async fn graph_idle_timeout_counts_model_activity() {
    use data_graph::timeout::TimeoutPolicy;
    use data_graph::{DataGraph, END, ExecutionConfig, START, State};
    use ddk_agent::AgentNode;

    let (agent, _, _) = agent("worker").await;
    let graph = DataGraph::builder("agent-progress")
        .channels(&["prompt", "reply"])
        .node(AgentNode::new("worker", Arc::new(agent), "prompt", "reply"))
        .node_timeout(
            "worker",
            TimeoutPolicy {
                idle_timeout: Some(Duration::from_millis(170)),
                ..Default::default()
            },
        )
        .edge(START, "worker")
        .edge("worker", END)
        .build()
        .unwrap();
    let state = State::from([("prompt".into(), "progress".into())]);
    let out = graph
        .invoke(state, ExecutionConfig::new("progress"))
        .await
        .unwrap();
    assert_eq!(out["reply"], "reply to progress");
}

#[cfg(feature = "graph")]
#[tokio::test]
async fn graph_timeout_and_resume_keep_the_harness_tool_to_one_execution() {
    use data_graph::timeout::{OnTimeout, TimeoutPolicy};
    use data_graph::{
        DataGraph, END, ExecutionConfig, GovernedNode, GraphError, InMemoryActionLedger,
        MemoryCheckpointer, START, State,
    };
    use ddk_agent::AgentNode;

    for governed in [false, true] {
        let (agent, session, _) = agent("worker").await;
        let config = ExecutionConfig::new("timeout")
            .with_action_ledger(Arc::new(InMemoryActionLedger::new()));
        let builder = DataGraph::builder("agent-timeout")
            .channels(&["prompt", "reply"])
            .node(AgentNode::new("worker", Arc::new(agent), "prompt", "reply"))
            .node_timeout(
                "worker",
                TimeoutPolicy {
                    run_timeout: Some(Duration::from_millis(150)),
                    on_timeout: OnTimeout::Retry { max_attempts: 3 },
                    ..Default::default()
                },
            )
            .checkpointer(MemoryCheckpointer::new())
            .edge(START, "worker")
            .edge("worker", END);
        let builder = if governed {
            builder.governed_node("worker", GovernedNode::new())
        } else {
            builder
        };
        let graph = builder.build().unwrap();
        let state = State::from([("prompt".into(), "effect".into())]);
        let first = graph
            .invoke(state.clone(), config.clone())
            .await
            .unwrap_err();
        assert!(matches!(first, GraphError::NodeTimedOut { .. }), "{first}");
        let recovery = graph.invoke(state, config).await.unwrap_err().to_string();
        let reason = if governed {
            "graph.outcome_unknown"
        } else {
            "may have taken effect"
        };
        assert!(recovery.contains(reason), "{recovery}");
        assert_eq!(session.tool_runs.load(Ordering::SeqCst), 1);
    }
}
