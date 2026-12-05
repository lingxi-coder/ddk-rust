// Modified for Data Graph from ADK-Rust fa30cd6e. See README.md for attribution.
//! Governed graph nodes claim each call in an action ledger, at most once per lineage.
//! The host decides whether a call may run. The ledger and checkpoint effect log
//! answer replays, including calls from forks. A call begun without an outcome
//! reports an unknown outcome and stops execution.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use thiserror::Error;

use crate::action_ledger::{
    ActionLedger, ActionLedgerError, ActionOutcome, ActionRecord, NodeEffect, is_not_run,
    json_digest, not_run_text,
};
use crate::checkpoint::Checkpointer;
use crate::error::{GraphError, Result};
use crate::graph::CompiledGraph;
use crate::interrupt::GraphApprovalPause;
use crate::node::{Node, NodeContext, NodeOutput};
use crate::record::NodeStatus;
use crate::state::{Checkpoint, State};

/// A proposed governed call, passed to the host before the ledger is written.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ApprovalRequest {
    /// The same key the node receives through its execution context.
    pub operation_id: String,
    /// The name of the node in its graph.
    pub node: String,
    /// The arguments presented for this call.
    pub args: Value,
    /// The node's declared effect.
    pub effect: NodeEffect,
    /// The graph's shape entry for the node, including its approval settings.
    pub declaration: Value,
}

/// The host's decision about one governed call.
#[derive(Debug, Clone, PartialEq)]
pub enum ApprovalDecision {
    /// Execute the call with these arguments. Return the request's arguments to approve them as given.
    Execute { args: Value },
    /// Suspend the graph until the host has a decision.
    Pending,
    /// Decline the call without executing it.
    Refuse { reason: String },
}

/// Evaluates governed calls using the host's approval rules.
#[async_trait]
pub trait NodeApproval: Send + Sync {
    /// The graph passes an answer only when the same request is resuming its pause.
    async fn decide(
        &self,
        request: &ApprovalRequest,
        answer: Option<&Value>,
    ) -> Result<ApprovalDecision>;
}

/// How a governed node is governed (spec 3.3 §12).
///
/// # Example
///
/// ```
/// use data_graph::governed::GovernedNode;
///
/// let pay = GovernedNode::new().with_approval().spending_money();
/// assert!(pay.requires_approval && pay.spends_money);
/// assert_eq!(serde_json::to_value(pay)?, serde_json::json!({
///     "requiresApproval": true,
///     "spendsMoney": true,
/// }));
/// # Ok::<(), serde_json::Error>(())
/// ```
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GovernedNode {
    /// Whether every call waits for a person, whatever the policy says.
    pub requires_approval: bool,
    /// Whether the call spends money, so surfaces treat its decision as high risk.
    pub spends_money: bool,
}

impl GovernedNode {
    /// A governed node that the policy alone decides and that spends no money.
    pub fn new() -> Self {
        Self::default()
    }

    /// Every call waits for a person.
    #[must_use]
    pub fn with_approval(mut self) -> Self {
        self.requires_approval = true;
        self
    }

    /// The call spends money.
    #[must_use]
    pub fn spending_money(mut self) -> Self {
        self.spends_money = true;
        self
    }
}

/// Why a governed node did not run, or failed without running (spec 3.3 §12).
///
/// A run reports these as [`GraphError::NodeExecutionFailed`] whose message starts with
/// [`code`](Self::code); [`GovernedError::code_of`] reads the code back.
///
/// # Example
///
/// ```
/// use data_graph::GraphError;
/// use data_graph::governed::GovernedError;
///
/// let error: GraphError = GovernedError::NotRun { node: "pay".to_string() }.into();
/// assert_eq!(GovernedError::code_of(&error), Some("graph.not_run"));
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum GovernedError {
    /// The run has no approval gate, so the node is not run.
    #[error(
        "graph.not_run: governed node '{node}' was not run: the run has no host approval handler. Set \
         ExecutionConfig::with_approval"
    )]
    NotRun {
        /// The governed node.
        node: String,
    },
    /// The policy, a person, or the resumption check refused the call.
    #[error("graph.refused: governed node '{node}' was not run: {reason}")]
    Refused {
        /// The governed node.
        node: String,
        /// Why the call was refused.
        reason: String,
    },
    /// The call ran before and failed; it is not run again.
    #[error(
        "graph.recorded_failure: governed node '{node}' already ran this call and it failed: \
         {error}. It is not run again; fork with changed state to make a new call"
    )]
    RecordedFailure {
        /// The governed node.
        node: String,
        /// The error the call failed with.
        error: String,
    },
    /// The call began and recorded no outcome, so it may have taken effect.
    #[error(
        "graph.outcome_unknown: governed node '{node}' began this call before and recorded no \
         outcome, so it may have taken effect. It is not run again; check the effect, then \
         fork with changed state to make a new call (ledger key '{key}')"
    )]
    OutcomeUnknown {
        /// The governed node.
        node: String,
        /// The call's action-ledger key.
        key: String,
    },
    /// The call completed, but its writes are not in the effect log.
    #[error(
        "graph.effect_unavailable: governed node '{node}' already completed this call, but \
         its writes are not in the effect log. It is not run again (ledger key '{key}')"
    )]
    EffectUnavailable {
        /// The governed node.
        node: String,
        /// The call's action-ledger key.
        key: String,
    },
    /// An approver edited the call and the node cannot run an edited call.
    #[error(
        "graph.edit_unsupported: governed node '{node}' cannot run an edited call, so it was \
         not run. Approve the call as shown, or deny it"
    )]
    EditUnsupported {
        /// The governed node.
        node: String,
    },
    /// The action ledger, the approval gate or the effect log could not be read or written,
    /// or the run has no action ledger or the graph no checkpointer to keep the call to once.
    #[error("graph.unavailable: governed node '{node}' was not run: {detail}")]
    Unavailable {
        /// The governed node.
        node: String,
        /// What could not be reached.
        detail: String,
    },
}

impl GovernedError {
    /// Every code a governed failure starts with.
    pub const CODES: [&'static str; 7] = [
        "graph.not_run",
        "graph.refused",
        "graph.recorded_failure",
        "graph.outcome_unknown",
        "graph.effect_unavailable",
        "graph.edit_unsupported",
        "graph.unavailable",
    ];

    /// The stable code this failure's message starts with.
    ///
    /// # Example
    ///
    /// ```
    /// use data_graph::governed::GovernedError;
    ///
    /// let error = GovernedError::EditUnsupported { node: "pay".to_string() };
    /// assert_eq!(error.code(), "graph.edit_unsupported");
    /// assert!(error.to_string().starts_with("graph.edit_unsupported:"));
    /// ```
    pub fn code(&self) -> &'static str {
        match self {
            Self::NotRun { .. } => Self::CODES[0],
            Self::Refused { .. } => Self::CODES[1],
            Self::RecordedFailure { .. } => Self::CODES[2],
            Self::OutcomeUnknown { .. } => Self::CODES[3],
            Self::EffectUnavailable { .. } => Self::CODES[4],
            Self::EditUnsupported { .. } => Self::CODES[5],
            Self::Unavailable { .. } => Self::CODES[6],
        }
    }

    /// The governed code a graph error carries, if it is a governed failure.
    ///
    /// # Example
    ///
    /// ```
    /// use data_graph::GraphError;
    /// use data_graph::governed::GovernedError;
    ///
    /// let other = GraphError::NodeExecutionFailed { node: "x".into(), message: "boom".into() };
    /// assert_eq!(GovernedError::code_of(&other), None);
    /// ```
    pub fn code_of(error: &GraphError) -> Option<&'static str> {
        let GraphError::NodeExecutionFailed { message, .. } = error else { return None };
        Self::CODES
            .into_iter()
            .find(|code| message.strip_prefix(code).is_some_and(|rest| rest.starts_with(':')))
    }

    /// The node this failure belongs to.
    fn node(&self) -> &str {
        match self {
            Self::NotRun { node }
            | Self::Refused { node, .. }
            | Self::RecordedFailure { node, .. }
            | Self::OutcomeUnknown { node, .. }
            | Self::EffectUnavailable { node, .. }
            | Self::EditUnsupported { node }
            | Self::Unavailable { node, .. } => node,
        }
    }

    /// The status a node that failed this way is recorded with.
    fn status(&self) -> NodeStatus {
        match self {
            Self::NotRun { .. } => NodeStatus::NotRun,
            Self::Refused { .. } | Self::EditUnsupported { .. } => NodeStatus::Refused,
            Self::RecordedFailure { .. }
            | Self::OutcomeUnknown { .. }
            | Self::EffectUnavailable { .. }
            | Self::Unavailable { .. } => NodeStatus::Failed,
        }
    }
}

impl From<GovernedError> for GraphError {
    fn from(error: GovernedError) -> Self {
        GraphError::NodeExecutionFailed {
            node: error.node().to_string(),
            message: error.to_string(),
        }
    }
}

/// Checkpoint metadata key of one effect-log entry.
pub const EFFECT_METADATA_KEY: &str = "adk.graph.effect";

/// What one executed governed call wrote, as the effect log keeps it (spec 3.3 §12).
///
/// # Example
///
/// ```
/// use data_graph::governed::EffectRecord;
///
/// let effect = EffectRecord {
///     key: "graph/2:t1/3:pay/1/fnv1a128:00".to_string(),
///     node: "pay".to_string(),
///     writes: [("charge".to_string(), serde_json::json!({ "id": "ch_1" }))].into(),
///     goto: None,
///     goto_parent: None,
///     thread: "t1".to_string(),
///     checkpoint: "c2".to_string(),
///     at: chrono::Utc::now(),
/// };
/// assert_eq!(serde_json::to_value(&effect)?["writes"]["charge"]["id"], "ch_1");
/// # Ok::<(), serde_json::Error>(())
/// ```
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EffectRecord {
    /// The call's action-ledger key.
    pub key: String,
    /// The governed node that made the call.
    pub node: String,
    /// The state updates the node returned.
    pub writes: BTreeMap<String, Value>,
    /// The successors the node named in place of its edges, if it named any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub goto: Option<Vec<String>>,
    /// The nodes of the graph holding a subgraph that the node handed control to, if it
    /// named any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub goto_parent: Option<Vec<String>>,
    /// The thread the call ran on.
    pub thread: String,
    /// The checkpoint that records the step the call ran in.
    pub checkpoint: String,
    /// When the call completed, to the microsecond.
    pub at: DateTime<Utc>,
}

/// The effect-log thread of the lineage that started at thread `root`.
///
/// # Example
///
/// ```
/// assert_eq!(data_graph::governed::effect_log_thread("t1"), "t1:effects");
/// ```
pub fn effect_log_thread(root: &str) -> String {
    format!("{root}:effects")
}

/// Every entry of the effect log of the lineage that started at thread `root`, oldest
/// first.
///
/// # Errors
///
/// Returns the checkpointer's error, or [`GraphError::SerializationError`] for a
/// malformed entry.
///
/// # Example
///
/// ```
/// use data_graph::checkpoint::MemoryCheckpointer;
///
/// # #[tokio::main(flavor = "current_thread")]
/// # async fn main() -> data_graph::Result<()> {
/// let checkpointer = MemoryCheckpointer::new();
/// assert!(data_graph::governed::effect_log(&checkpointer, "t1").await?.is_empty());
/// # Ok(())
/// # }
/// ```
pub async fn effect_log(checkpointer: &dyn Checkpointer, root: &str) -> Result<Vec<EffectRecord>> {
    let entries = checkpointer.list(&effect_log_thread(root)).await?;
    entries
        .iter()
        .filter_map(|checkpoint| checkpoint.metadata.get(EFFECT_METADATA_KEY))
        .map(|value| {
            serde_json::from_value(value.clone()).map_err(|error| {
                GraphError::SerializationError(format!("effect log entry is malformed: {error}"))
            })
        })
        .collect()
}

/// Appends `entry` to the effect log of `root`, after its newest entry.
async fn append_effect(
    checkpointer: &dyn Checkpointer,
    root: &str,
    entry: &EffectRecord,
) -> Result<()> {
    let thread = effect_log_thread(root);
    let value = serde_json::to_value(entry)?;
    // Sibling forks append to one log; a conflict means another fork appended first.
    for _ in 0..16 {
        let (version, index) = checkpointer
            .load(&thread)
            .await?
            .map_or((1, 0), |newest| (newest.version + 1, newest.step + 1));
        let checkpoint = Checkpoint::new(&thread, State::new(), index, Vec::new())
            .with_version(version)
            .with_metadata(EFFECT_METADATA_KEY, value.clone());
        match checkpointer.save(&checkpoint).await {
            Ok(_) => return Ok(()),
            Err(GraphError::CheckpointConflict { .. }) => continue,
            Err(error) => return Err(error),
        }
    }
    Err(GraphError::CheckpointError(format!(
        "the effect log '{thread}' kept changing while an entry was appended"
    )))
}
/// How many refused attempts one call may record before its key is exhausted.
const MAX_SLOTS: u32 = 16;

/// Everything one dispatch of a governed node needs, taken from the executor before the
/// step's futures start.
pub(crate) struct GovernedDispatch {
    pub(crate) node_name: String,
    pub(crate) node: Arc<dyn Node>,
    pub(crate) governed: GovernedNode,
    pub(crate) effect: NodeEffect,
    /// The node's shape entry, which its `ToolOrigin` binds to.
    pub(crate) declaration: Value,
    pub(crate) root: String,
    pub(crate) occurrence: u32,
    /// The request this node paused with, when this dispatch resumes that pause.
    pub(crate) held: Option<ApprovalRequest>,
    pub(crate) checkpointer: Option<Arc<dyn Checkpointer>>,
    pub(crate) thread_id: String,
    /// The id of the checkpoint that will record this step.
    pub(crate) checkpoint_id: String,
    pub(crate) run_timeout: Option<Duration>,
}

/// What one dispatch of a governed node produced.
pub(crate) struct GovernedRun {
    pub(crate) output: Result<NodeOutput>,
    pub(crate) status: NodeStatus,
    pub(crate) effect_key: Option<String>,
    /// The request the node paused with, when it paused for a decision.
    pub(crate) held: Option<ApprovalRequest>,
}

impl GovernedRun {
    fn failed(error: GovernedError, effect_key: Option<String>) -> Self {
        let status = error.status();
        Self { output: Err(error.into()), status, effect_key, held: None }
    }
}

impl CompiledGraph {
    /// Puts a node's calls on the governed path (spec 3.3 §12).
    ///
    /// The node then runs through the host approval handler, when configured, at
    /// most once per call in its lineage; see the [module documentation](self). A graph
    /// that governs no node behaves as before.
    ///
    /// # Example
    ///
    /// ```
    /// use data_graph::edge::{END, START};
    /// use data_graph::governed::GovernedNode;
    /// use data_graph::graph::StateGraph;
    /// use data_graph::node::NodeOutput;
    ///
    /// let graph = StateGraph::with_channels(&["sent"])
    ///     .add_node_fn("notify", |_ctx| async { Ok(NodeOutput::new()) })
    ///     .add_edge(START, "notify")
    ///     .add_edge("notify", END)
    ///     .compile()?
    ///     .with_governed_node("notify", GovernedNode::new().with_approval());
    /// assert!(graph.shape().nodes[0].governed.is_some());
    /// # Ok::<(), data_graph::GraphError>(())
    /// ```
    #[must_use]
    pub fn with_governed_node(mut self, node: &str, governed: GovernedNode) -> Self {
        self.governed_nodes.insert(node.to_string(), governed);
        self
    }

    /// Whether `node` is governed.
    pub(crate) fn is_governed(&self, node: &str) -> bool {
        self.governed_nodes.contains_key(node)
    }

    /// Fails when a name governed is not a node of this graph: the node meant would run
    /// ungoverned.
    pub(crate) fn check_governed_nodes(&self) -> Result<()> {
        let mut unknown: Vec<&String> =
            self.governed_nodes.keys().filter(|name| !self.nodes.contains_key(*name)).collect();
        unknown.sort();
        match unknown.first() {
            Some(name) => Err(GraphError::InvalidGraph(format!(
                "governed node '{name}' is not a node of this graph, so the node it names \
                 would run ungoverned. Govern a node by the name it was added under"
            ))),
            None => Ok(()),
        }
    }
}

/// Runs one dispatch of a governed node through the bracket described in the
/// [module documentation](self).
pub(crate) async fn dispatch(dispatch: GovernedDispatch, ctx: &NodeContext) -> GovernedRun {
    debug_assert!(ctx.governed_call(), "a governed node's context is marked as its call");
    let node = dispatch.node_name.clone();
    // A node that does nothing here, or cannot act, asks no one about a call that would
    // not run.
    match dispatch.node.will_act(ctx) {
        Ok(true) => {}
        Ok(false) => {
            tracing::debug!(node = %node, "governed node does nothing here; no decision");
            return GovernedRun {
                output: Ok(NodeOutput::new()),
                status: NodeStatus::Done,
                effect_key: None,
                held: None,
            };
        }
        Err(error) => {
            return GovernedRun {
                output: Err(error),
                status: NodeStatus::Failed,
                effect_key: None,
                held: None,
            };
        }
    }

    // The call is kept to once by the action ledger and the lineage's checkpoints.
    let Some(ledger) = ctx.config.action_ledger.as_deref() else {
        return GovernedRun::failed(
            GovernedError::Unavailable {
                node,
                detail: "the run has no action ledger, so its call could not be kept to once. \
                         Set ExecutionConfig::with_action_ledger"
                    .to_string(),
            },
            None,
        );
    };
    if dispatch.checkpointer.is_none() {
        return GovernedRun::failed(
            GovernedError::Unavailable {
                node,
                detail: "the graph has no checkpointer, so its call could not be kept to once \
                         in its lineage. Add one with with_checkpointer"
                    .to_string(),
            },
            None,
        );
    }

    let call_args = dispatch.node.call_args(ctx).unwrap_or_else(|| state_args(&ctx.state));
    let base_key = format!(
        "graph/{}:{}/{}:{node}/{}/{}",
        dispatch.root.len(),
        dispatch.root,
        node.len(),
        dispatch.occurrence,
        json_digest(&call_args)
    );

    // 2. The action ledger, before the governed path: a call that already happened is
    // answered from its record and creates no decision.
    let key = match lookup(ledger, &node, &base_key).await {
        Lookup::Free(key) => key,
        Lookup::Done(key) => return replay(&dispatch, key).await,
        Lookup::Failed(run) => return *run,
    };

    // Only a matching held request can consume an answer. When arguments change,
    // the host sees the new request with no answer and can decide again.
    let edited = if let Some(approval) = &ctx.config.approval {
        let request = ApprovalRequest {
            operation_id: key.clone(),
            node: node.clone(),
            args: call_args.clone(),
            effect: dispatch.effect,
            declaration: dispatch.declaration.clone(),
        };
        let answer = dispatch.held.as_ref().filter(|held| *held == &request);
        let decision = approval.decide(&request, answer.and_then(|_| ctx.resume_value())).await;
        match decision {
            Ok(ApprovalDecision::Execute { args }) => (args != call_args).then_some(args),
            Ok(ApprovalDecision::Pending) => {
                let interrupt = GraphApprovalPause::pending_interrupt(node, request.clone());
                return GovernedRun {
                    output: Ok(NodeOutput::new().with_interrupt(interrupt)),
                    status: NodeStatus::Paused,
                    effect_key: Some(key),
                    held: Some(request),
                };
            }
            Ok(ApprovalDecision::Refuse { reason }) => {
                return GovernedRun::failed(GovernedError::Refused { node, reason }, Some(key));
            }
            Err(error) => {
                return GovernedRun::failed(
                    GovernedError::Unavailable {
                        node,
                        detail: format!("the host approval handler failed: {error}"),
                    },
                    Some(key),
                );
            }
        }
    } else if dispatch.governed.requires_approval {
        return GovernedRun::failed(GovernedError::NotRun { node }, Some(key));
    } else {
        None
    };

    // Begin, run, complete.
    let record = ActionRecord::new(
        key.clone(),
        node.clone(),
        edited.as_ref().unwrap_or(&call_args),
        dispatch.effect,
    );
    match ledger.begin(&record).await {
        Ok(()) => {}
        Err(ActionLedgerError::DuplicateKey(_)) => {
            // Another run began this call between the lookup and now.
            return GovernedRun::failed(
                GovernedError::OutcomeUnknown { node, key: key.clone() },
                Some(key),
            );
        }
        Err(error) => {
            return GovernedRun::failed(
                GovernedError::Unavailable {
                    node,
                    detail: format!("the action ledger could not record the call: {}", error),
                },
                Some(key),
            );
        }
    };

    let mut ctx = ctx.clone();
    ctx.set_operation_id(key.clone());
    crate::executor::begin_attempt(&ctx);
    let ran = run_with_timeout(&node, dispatch.run_timeout, async {
        match edited {
            Some(args) => dispatch.node.run_call(&ctx, args).await,
            None => dispatch.node.execute(&ctx).await,
        }
    })
    .await;

    match ran {
        Ok(output) if output.interrupt.is_some() => {
            // The node paused instead of acting, so the call did not run.
            let note = not_run_text("the node paused before it acted");
            complete(ledger, &node, &key, ActionOutcome::Failed { error: note }).await;
            GovernedRun {
                output: Ok(output),
                status: NodeStatus::Paused,
                effect_key: Some(key),
                held: None,
            }
        }
        Ok(output) => {
            let writes: BTreeMap<String, Value> =
                output.updates.iter().map(|(key, value)| (key.clone(), value.clone())).collect();
            let digest = json_digest(&serde_json::to_value(&writes).unwrap_or_default());
            complete(ledger, &node, &key, ActionOutcome::Succeeded { result_digest: digest }).await;
            if let Some(checkpointer) = &dispatch.checkpointer {
                let entry = EffectRecord {
                    key: key.clone(),
                    node: node.clone(),
                    writes,
                    goto: output.goto.clone(),
                    goto_parent: output.goto_parent.clone(),
                    thread: dispatch.thread_id.clone(),
                    checkpoint: dispatch.checkpoint_id.clone(),
                    at: crate::record::now(),
                };
                if let Err(error) =
                    append_effect(checkpointer.as_ref(), &dispatch.root, &entry).await
                {
                    // The call ran; a later replay fails closed with effect_unavailable.
                    tracing::error!(
                        node = %node,
                        error = %error,
                        "the effect log could not record a governed call's writes"
                    );
                }
            }
            GovernedRun {
                output: Ok(output),
                status: NodeStatus::Done,
                effect_key: Some(key),
                held: None,
            }
        }
        Err(error) if GovernedError::code_of(&error) == Some("graph.refused") => {
            // The node refused to send the call, such as for a changed credential.
            let note = not_run_text("the node refused the call");
            complete(ledger, &node, &key, ActionOutcome::Failed { error: note }).await;
            GovernedRun {
                output: Err(error),
                status: NodeStatus::Refused,
                effect_key: Some(key),
                held: None,
            }
        }
        Err(error) if GovernedError::code_of(&error) == Some("graph.edit_unsupported") => {
            let note = not_run_text("the node cannot run an edited call");
            complete(ledger, &node, &key, ActionOutcome::Failed { error: note }).await;
            GovernedRun::failed(GovernedError::EditUnsupported { node }, Some(key))
        }
        Err(error)
            if matches!(error, GraphError::NodeTimedOut { .. })
                || GovernedError::code_of(&error) == Some("graph.outcome_unknown") =>
        {
            // The call may have taken effect, so its record stays begun: a replay fails
            // closed with outcome_unknown.
            tracing::warn!(node = %node, "governed node's outcome is unknown");
            GovernedRun {
                output: Err(error),
                status: NodeStatus::Failed,
                effect_key: Some(key),
                held: None,
            }
        }
        Err(error) => {
            complete(
                ledger,
                &node,
                &key,
                ActionOutcome::Failed { error: format!("node failed: {error}") },
            )
            .await;
            GovernedRun {
                output: Err(error),
                status: NodeStatus::Failed,
                effect_key: Some(key),
                held: None,
            }
        }
    }
}

/// What the action ledger holds for a call.
enum Lookup {
    /// Nothing, or only refused attempts: the call may run under this key.
    Free(String),
    /// The call completed under this key.
    Done(String),
    /// The call cannot run: it failed, or its outcome is unknown, or the ledger failed.
    Failed(Box<GovernedRun>),
}

/// Reads the ledger for the call `base` names. A refused attempt is recorded as not run
/// and asks again under the next slot, `{base}#2`, because a ledger key begins once.
async fn lookup(ledger: &dyn ActionLedger, node: &str, base: &str) -> Lookup {
    for slot in 1..=MAX_SLOTS {
        let key = if slot == 1 { base.to_string() } else { format!("{base}#{slot}") };
        let record = match ledger.get(&key).await {
            Ok(record) => record,
            Err(error) => {
                return Lookup::Failed(Box::new(GovernedRun::failed(
                    GovernedError::Unavailable {
                        node: node.to_string(),
                        detail: format!("the action ledger could not be read: {}", error),
                    },
                    Some(key),
                )));
            }
        };
        let Some(record) = record else { return Lookup::Free(key) };
        match record.outcome {
            Some(ActionOutcome::Succeeded { .. }) => return Lookup::Done(key),
            Some(ActionOutcome::Failed { error }) if is_not_run(&error) => continue,
            Some(ActionOutcome::Failed { error }) => {
                return Lookup::Failed(Box::new(GovernedRun::failed(
                    GovernedError::RecordedFailure { node: node.to_string(), error },
                    Some(key),
                )));
            }
            // Begun without an outcome, or an outcome this version does not know.
            _ => {
                return Lookup::Failed(Box::new(GovernedRun::failed(
                    GovernedError::OutcomeUnknown { node: node.to_string(), key: key.clone() },
                    Some(key),
                )));
            }
        }
    }
    Lookup::Failed(Box::new(GovernedRun::failed(
        GovernedError::Unavailable {
            node: node.to_string(),
            detail: format!("the call was refused {MAX_SLOTS} times; fork to make a new call"),
        },
        Some(base.to_string()),
    )))
}

/// Answers a call that already completed from the effect log, without running it.
async fn replay(dispatch: &GovernedDispatch, key: String) -> GovernedRun {
    let node = dispatch.node_name.clone();
    let Some(checkpointer) = &dispatch.checkpointer else {
        return GovernedRun::failed(
            GovernedError::EffectUnavailable { node, key: key.clone() },
            Some(key),
        );
    };
    let effect = match effect_log(checkpointer.as_ref(), &dispatch.root).await {
        Ok(entries) => entries.into_iter().rev().find(|entry| entry.key == key),
        Err(error) => {
            return GovernedRun::failed(
                GovernedError::Unavailable {
                    node,
                    detail: format!("the effect log could not be read: {error}"),
                },
                Some(key),
            );
        }
    };
    let Some(effect) = effect else {
        return GovernedRun::failed(
            GovernedError::EffectUnavailable { node, key: key.clone() },
            Some(key),
        );
    };
    tracing::info!(node = %node, effect.key = %key, "governed call answered from its record");
    let mut output = NodeOutput::new().with_updates(effect.writes.into_iter().collect());
    output.goto = effect.goto;
    output.goto_parent = effect.goto_parent;
    GovernedRun {
        output: Ok(output),
        status: NodeStatus::Recorded,
        effect_key: Some(key),
        held: None,
    }
}

/// Withdraws the decision a governed node waited for when it will not wait any more.
/// Records a begun call's outcome; a failure is logged, and a replay then reports the
/// outcome as unknown.
async fn complete(ledger: &dyn ActionLedger, node: &str, key: &str, outcome: ActionOutcome) {
    if let Err(error) = ledger.complete(key, outcome).await {
        tracing::error!(
            node = %node,
            effect.key = %key,
            error = %error,
            "the action ledger could not record a governed call's outcome"
        );
    }
}

/// Runs a governed node's call under its run timeout, once: a timed-out call is never
/// retried, because it may have taken effect.
async fn run_with_timeout(
    node: &str,
    timeout: Option<Duration>,
    call: impl std::future::Future<Output = Result<NodeOutput>>,
) -> Result<NodeOutput> {
    match timeout {
        Some(limit) => tokio::time::timeout(limit, call).await.unwrap_or_else(|_| {
            Err(GraphError::NodeTimedOut { node: node.to_string(), elapsed: limit })
        }),
        None => call.await,
    }
}

/// The default arguments are the state the node reads.
fn state_args(state: &State) -> Value {
    serde_json::to_value(state).unwrap_or(Value::Null)
}

#[cfg(feature = "action-http")]
/// The failure of a governed call that was sent and whose outcome did not come back
/// (spec 3.3 §12): its record stays begun, so it is never run again.
pub(crate) fn sent_without_outcome(node: &str, detail: &str) -> GraphError {
    GraphError::NodeExecutionFailed {
        node: node.to_string(),
        message: format!(
            "graph.outcome_unknown: governed node '{node}' sent its call and {detail}, so it may \
             have taken effect. It is not run again; check the effect, then fork with changed \
             state to make a new call"
        ),
    }
}
