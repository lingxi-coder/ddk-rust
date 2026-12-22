// Modified for Data Graph from ADK-Rust fa30cd6e. See README.md for attribution.
//! Node types for graph execution
//!
//! Nodes are the computational units in a graph. They receive state and return updates.

use crate::error::{GraphError, Result};
use crate::interrupt::Interrupt;
use crate::state::State;
use crate::stream::StreamEvent;
use crate::timeout::ProgressHandle;
use async_trait::async_trait;
use serde_json::Value;
use std::any::Any;
use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex, PoisonError};

use crate::action_ledger::ActionLedger;
use crate::governed::NodeApproval;

/// Configuration passed to nodes during execution
#[derive(Clone)]
pub struct ExecutionConfig {
    /// Thread identifier for checkpointing
    pub thread_id: String,
    /// Resume from a specific checkpoint
    pub resume_from: Option<String>,
    /// Answers to pauses, keyed by what paused.
    ///
    /// | Key | Who reads the value |
    /// |-----|---------------------|
    /// | A continuation key such as `interrupt-1` | The `#[entrypoint]` interrupt site with that key, which returns it instead of suspending |
    /// | The name of a graph node that paused with a dynamic interrupt | That node, through [`NodeContext::resume_value`], in the step that resumes it |
    ///
    /// A graph node's answer is not written to state, so it answers one pause: a
    /// node that runs again later, such as in the next pass of a loop or on the
    /// next invocation over a fresh thread, pauses again.
    pub resume_values: HashMap<String, Value>,
    /// Answers bind to interrupt ids only (LangGraph's strict resume).
    ///
    /// With it, every key of [`resume_values`](Self::resume_values) must be the id of a
    /// pause pending in the thread ([`Interrupt::id`](crate::interrupt::Interrupt::id)):
    /// an answer to a pause already answered, to a node by name, or to a question the
    /// node no longer asks is refused with
    /// [`GraphError::ResumeRejected`](crate::error::GraphError::ResumeRejected) before any
    /// node runs. Off by default, where a node name answers that node's pause too.
    pub strict_resume: bool,
    /// How many super-steps one run may take before it fails with
    /// [`GraphError::RecursionLimitExceeded`](crate::error::GraphError::RecursionLimitExceeded).
    ///
    /// `None` uses the graph's own limit, set with
    /// [`CompiledGraph::with_recursion_limit`](crate::graph::CompiledGraph::with_recursion_limit)
    /// or [`DataGraphBuilder::recursion_limit`](crate::data_graph::DataGraphBuilder::recursion_limit)
    /// (100 when neither is set); a value here overrides it for this run.
    pub recursion_limit: Option<usize>,
    /// Additional configuration
    pub metadata: HashMap<String, Value>,
    /// When the run writes each super-step's checkpoint. Defaults to
    /// [`Durability::Sync`](crate::checkpoint::Durability::Sync).
    pub durability: crate::checkpoint::Durability,
    /// Cancels a functional-API run.
    ///
    /// An `#[entrypoint]` run hands this token to its `TaskContext` and stops when
    /// it is cancelled: the task running at that moment is abandoned, no later task
    /// starts, and the run returns
    /// [`GraphError::Cancelled`](crate::error::GraphError::Cancelled). Unset, the
    /// run gets a token nobody else holds.
    #[cfg(feature = "cancellation")]
    pub cancellation_token: Option<tokio_util::sync::CancellationToken>,
    /// The lineage root a subgraph's run keys its governed nodes' records by, derived from
    /// the parent's, so a fork of the parent finds the records its source wrote.
    pub(crate) lineage_root: Option<String>,
    pub(crate) action_ledger: Option<Arc<dyn ActionLedger>>,
    pub(crate) approval: Option<Arc<dyn NodeApproval>>,
    caller: Option<Arc<dyn Any + Send + Sync>>,
}

impl ExecutionConfig {
    /// Create a new config with the given thread ID
    pub fn new(thread_id: &str) -> Self {
        Self {
            thread_id: thread_id.to_string(),
            resume_from: None,
            resume_values: HashMap::new(),
            strict_resume: false,
            recursion_limit: None,
            metadata: HashMap::new(),
            durability: crate::checkpoint::Durability::default(),
            lineage_root: None,
            action_ledger: None,
            approval: None,
            caller: None,
            #[cfg(feature = "cancellation")]
            cancellation_token: None,
        }
    }

    /// Sets what this run acts for, such as the conversation that started it.
    ///
    /// Every node reads it back with [`caller`](Self::caller), the nodes of a subgraph
    /// included. It belongs to one run: it is never written to state or a checkpoint, so
    /// a resumed run is given its caller again.
    ///
    /// # Example
    ///
    /// ```
    /// use data_graph::node::ExecutionConfig;
    /// use std::sync::Arc;
    ///
    /// struct Conversation(&'static str);
    ///
    /// let config = ExecutionConfig::new("refund-42").with_caller(Arc::new(Conversation("c-7")));
    /// assert_eq!(config.caller::<Conversation>().unwrap().0, "c-7");
    /// assert!(config.caller::<String>().is_none());
    /// ```
    #[must_use]
    pub fn with_caller<T: Any + Send + Sync>(mut self, caller: Arc<T>) -> Self {
        self.caller = Some(caller);
        self
    }

    /// What this run acts for, when it was given a `T`. See [`with_caller`](Self::with_caller).
    pub fn caller<T: Any + Send + Sync>(&self) -> Option<Arc<T>> {
        self.caller.clone()?.downcast().ok()
    }

    /// The configuration of a graph this run's node runs on `thread`: the same caller,
    /// ledger and approval handler, and nothing that belongs to this run's own thread.
    pub(crate) fn nested(&self, thread: &str) -> Self {
        Self {
            action_ledger: self.action_ledger.clone(),
            approval: self.approval.clone(),
            caller: self.caller.clone(),
            ..Self::new(thread)
        }
    }

    /// Sets the ledger for governed nodes. Use the same durable ledger across resumes and forks.
    pub fn with_action_ledger(mut self, ledger: Arc<dyn ActionLedger>) -> Self {
        self.action_ledger = Some(ledger);
        self
    }

    /// Sets the host's approval handler for governed nodes.
    pub fn with_approval(mut self, approval: Arc<dyn NodeApproval>) -> Self {
        self.approval = Some(approval);
        self
    }

    /// Attaches a cancellation token for nodes and functional runs.
    ///
    /// See [`ExecutionConfig::cancellation_token`].
    ///
    /// # Example
    ///
    /// ```
    /// use data_graph::node::ExecutionConfig;
    /// use tokio_util::sync::CancellationToken;
    ///
    /// let token = CancellationToken::new();
    /// let config = ExecutionConfig::new("triage-7").with_cancellation_token(token.clone());
    /// token.cancel();
    /// assert!(config.cancellation_token.is_some_and(|token| token.is_cancelled()));
    /// ```
    #[cfg(feature = "cancellation")]
    #[must_use]
    pub fn with_cancellation_token(mut self, token: tokio_util::sync::CancellationToken) -> Self {
        self.cancellation_token = Some(token);
        self
    }

    pub(crate) async fn cancelled(&self) {
        #[cfg(feature = "cancellation")]
        if let Some(token) = &self.cancellation_token {
            token.cancelled().await;
            return;
        }
        std::future::pending::<()>().await;
    }

    /// Sets when the run writes each super-step's checkpoint.
    ///
    /// # Example
    ///
    /// ```
    /// use data_graph::checkpoint::Durability;
    /// use data_graph::node::ExecutionConfig;
    ///
    /// let config = ExecutionConfig::new("thread").with_durability(Durability::Exit);
    /// assert_eq!(config.durability, Durability::Exit);
    /// ```
    pub fn with_durability(mut self, durability: crate::checkpoint::Durability) -> Self {
        self.durability = durability;
        self
    }

    /// Overrides the graph's recursion limit for this run.
    ///
    /// # Example
    ///
    /// ```
    /// use data_graph::node::ExecutionConfig;
    ///
    /// let config = ExecutionConfig::new("thread").with_recursion_limit(500);
    /// assert_eq!(config.recursion_limit, Some(500));
    /// assert_eq!(ExecutionConfig::new("thread").recursion_limit, None);
    /// ```
    pub fn with_recursion_limit(mut self, limit: usize) -> Self {
        self.recursion_limit = Some(limit);
        self
    }

    /// Resume from a specific checkpoint
    pub fn with_resume_from(mut self, checkpoint_id: &str) -> Self {
        self.resume_from = Some(checkpoint_id.to_string());
        self
    }

    /// Supplies the answer to a pause.
    ///
    /// `key` is the key a suspended `#[entrypoint]` run reported, such as
    /// `interrupt-1`, or the name of a graph node that paused with a dynamic
    /// interrupt. See [`ExecutionConfig::resume_values`].
    ///
    /// # Example
    ///
    /// ```
    /// use data_graph::node::ExecutionConfig;
    /// use serde_json::json;
    ///
    /// // A functional-API interrupt site.
    /// let config = ExecutionConfig::new("refund-42")
    ///     .with_resume_from("checkpoint-id")
    ///     .with_resume_value("interrupt-1", json!({ "approved": true }));
    /// assert_eq!(config.resume_values.get("interrupt-1"), Some(&json!({ "approved": true })));
    ///
    /// // A graph node named `review` that paused.
    /// let config = ExecutionConfig::new("refund-42").with_resume_value("review", json!("approve"));
    /// assert_eq!(config.resume_values.get("review"), Some(&json!("approve")));
    /// ```
    #[must_use]
    pub fn with_resume_value(mut self, key: impl Into<String>, value: Value) -> Self {
        self.resume_values.insert(key.into(), value);
        self
    }

    /// Accepts answers only under the ids of pending pauses; see
    /// [`ExecutionConfig::strict_resume`].
    ///
    /// # Example
    ///
    /// ```
    /// use data_graph::node::ExecutionConfig;
    /// use serde_json::json;
    ///
    /// let config = ExecutionConfig::new("refund-42")
    ///     .strict_resume()
    ///     .with_resume_value("int_3f2a9c0d41b7e6a85c1d2e3f4a5b6c7d", json!({ "approved": true }));
    /// assert!(config.strict_resume);
    /// ```
    #[must_use]
    pub fn strict_resume(mut self) -> Self {
        self.strict_resume = true;
        self
    }

    /// Add metadata
    pub fn with_metadata(mut self, key: &str, value: Value) -> Self {
        self.metadata.insert(key.to_string(), value);
        self
    }
}

impl Default for ExecutionConfig {
    fn default() -> Self {
        Self::new(&uuid::Uuid::new_v4().to_string())
    }
}

/// Context passed to nodes during execution
#[derive(Clone)]
pub struct NodeContext {
    /// Host resources for this graph. Never serialized into state or checkpoints.
    pub resources: crate::ResourceRegistry,
    /// Current graph state (read-only view)
    pub state: State,
    /// Configuration for this execution
    pub config: ExecutionConfig,
    /// Current step number
    pub step: usize,
    /// Optional progress handle for idle timeout tracking.
    /// When present, calling [`report_progress()`](Self::report_progress) resets the idle timeout counter.
    progress_handle: Option<ProgressHandle>,
    /// Set by the executor when this node may invoke other nodes.
    children: Option<std::sync::Arc<crate::child::ChildInvoker>>,
    /// The schema of the graph running this node, for a node that projects state.
    parent_schema: Option<std::sync::Arc<crate::state::StateSchema>>,
    operation_id: Option<String>,
    /// The answer to this node's own pause, in the step that resumes it.
    resume_value: Option<Value>,
    /// What this node kept when it paused, in the step that resumes it.
    pause_state: Option<Value>,
    /// What this execution keeps in case it pauses, shared with the executor.
    kept: Arc<Mutex<Option<Value>>>,
    /// Whether what this node keeps reaches the execution that resumes it.
    resumable: bool,
    /// Whether the node runs through the governed bracket, which sends its call once.
    governed: bool,
}

impl NodeContext {
    /// Supply a scope for direct node execution outside a graph.
    #[must_use]
    pub fn with_resources(mut self, resources: crate::ResourceRegistry) -> Self {
        self.resources = resources;
        self
    }

    /// Create a new node context
    pub fn new(state: State, config: ExecutionConfig, step: usize) -> Self {
        Self::in_scope(state, config, step, Default::default())
    }

    pub(crate) fn in_scope(
        state: State,
        config: ExecutionConfig,
        step: usize,
        resources: crate::ResourceRegistry,
    ) -> Self {
        Self {
            state,
            config,
            step,
            resources,
            progress_handle: None,
            children: None,
            parent_schema: None,
            operation_id: None,
            resume_value: None,
            pause_state: None,
            kept: Arc::default(),
            resumable: true,
            governed: false,
        }
    }

    /// Whether this execution is a governed node's call, which runs once: an action node
    /// neither retries it nor hides its failure (spec 3.3 §12).
    pub(crate) fn governed_call(&self) -> bool {
        self.governed
    }

    /// Marks this execution as a governed node's call.
    pub(crate) fn set_governed_call(&mut self) {
        self.governed = true;
    }

    /// The answer to this node's pause, when this execution resumes it.
    ///
    /// Present only in the step that resumes a node that paused with a dynamic
    /// interrupt, and only when the caller supplied an answer under the node's
    /// name with [`ExecutionConfig::with_resume_value`]. A
    /// [`DataGraph`](crate::data_graph::DataGraph) supplies the turn's text. The
    /// answer is not written to state, so the next pause asks again.
    ///
    /// # Example
    ///
    /// ```
    /// use data_graph::node::{NodeContext, NodeOutput};
    ///
    /// async fn review(ctx: NodeContext) -> data_graph::Result<NodeOutput> {
    ///     match ctx.resume_value().and_then(|answer| answer.as_str()) {
    ///         Some("approve") => Ok(NodeOutput::new()),
    ///         Some(_) => Ok(NodeOutput::new().with_goto(["rejected"])),
    ///         None => Ok(NodeOutput::interrupt("approve this refund?")),
    ///     }
    /// }
    /// ```
    pub fn resume_value(&self) -> Option<&Value> {
        self.resume_value.as_ref()
    }

    /// Attaches the answer to this node's pause.
    pub(crate) fn set_resume_value(&mut self, value: Value) {
        self.resume_value = Some(value);
    }

    /// Keeps `state` for the execution that resumes this node, if this one pauses.
    ///
    /// A resumed node runs from its start again. A node with work it must not repeat, such
    /// as tool calls that already ran, keeps what it needs to continue here before it
    /// returns its interrupt, and reads it back with [`pause_state`](Self::pause_state).
    /// The value is saved in the pause's checkpoint. It is not part of the pause a caller
    /// is shown, and is dropped when the node finishes or fails instead of pausing.
    ///
    /// # Errors
    ///
    /// Returns [`GraphError::InvalidGraph`] when the graph has no checkpointer to save the
    /// value in: resuming would start the node over, and repeat the work.
    ///
    /// # Example
    ///
    /// ```
    /// use data_graph::node::{NodeContext, NodeOutput};
    /// use serde_json::json;
    ///
    /// async fn charge(ctx: NodeContext) -> data_graph::Result<NodeOutput> {
    ///     if let Some(quote) = ctx.pause_state() {
    ///         return Ok(NodeOutput::new().with_update("charged", quote["cents"].clone()));
    ///     }
    ///     ctx.keep_for_resume(json!({ "cents": 4200 }))?;
    ///     Ok(NodeOutput::interrupt("charge $42.00?"))
    /// }
    /// ```
    pub fn keep_for_resume(&self, state: Value) -> Result<()> {
        if !self.resumable {
            return Err(GraphError::InvalidGraph(
                "a node pauses with a state to continue from, and its graph has no checkpointer \
                 to save it in, so resuming would repeat the node's work. Add one with \
                 with_checkpointer"
                    .to_string(),
            ));
        }
        *self.kept.lock().unwrap_or_else(PoisonError::into_inner) = Some(state);
        Ok(())
    }

    /// Marks an execution whose pause starts the node over.
    pub(crate) fn set_not_resumable(&mut self) {
        self.resumable = false;
    }

    /// What this node kept with [`keep_for_resume`](Self::keep_for_resume) when it paused,
    /// in the step that resumes it.
    pub fn pause_state(&self) -> Option<&Value> {
        self.pause_state.as_ref()
    }

    pub(crate) fn set_pause_state(&mut self, state: Value) {
        self.pause_state = Some(state);
    }

    /// Takes what this execution kept.
    pub(crate) fn take_kept(&self) -> Option<Value> {
        self.kept.lock().unwrap_or_else(PoisonError::into_inner).take()
    }

    /// The machinery for invoking other nodes, if this context has it.
    /// The schema of the graph running this node.
    ///
    /// Attached by the executor. A node that projects state between two schemas
    /// needs it; most nodes do not.
    pub fn parent_schema(&self) -> Option<std::sync::Arc<crate::state::StateSchema>> {
        self.parent_schema.clone()
    }

    /// Attaches the running graph's schema.
    pub fn set_parent_schema(&mut self, schema: std::sync::Arc<crate::state::StateSchema>) {
        self.parent_schema = Some(schema);
    }

    /// The ledger key of this governed call, available while its node body executes.
    pub fn operation_id(&self) -> Option<&str> {
        self.operation_id.as_deref()
    }

    pub(crate) fn set_operation_id(&mut self, key: String) {
        self.operation_id = Some(key);
    }

    pub(crate) fn child_invoker(&self) -> Option<std::sync::Arc<crate::child::ChildInvoker>> {
        self.children.clone()
    }

    /// Attach the machinery for invoking other nodes.
    pub(crate) fn set_child_invoker(
        &mut self,
        invoker: std::sync::Arc<crate::child::ChildInvoker>,
    ) {
        self.children = Some(invoker);
    }

    /// Invoke another node and await its output.
    ///
    /// The child sees this node's state with `input` merged over it, and returns
    /// its updates as one object. Nothing is applied to the graph's state: the
    /// caller decides what to do with the result.
    ///
    /// A child that already completed under the same identity is not run again
    /// after a resume. See [`crate::child`] for how that identity is formed, and
    /// why a resumable parent should pass its own run id.
    ///
    /// # Errors
    ///
    /// Returns [`GraphError::NodeNotFound`](crate::error::GraphError::NodeNotFound)
    /// when no node has that name, whatever the child returns, and
    /// [`GraphError::Interrupted`](crate::error::GraphError::Interrupted) when the
    /// child pauses.
    pub async fn run_node(&self, child: &str, input: Value) -> Result<Value> {
        self.run_node_with(child, input, crate::child::RunNodeOptions::default()).await
    }

    /// Invoke another node with an explicit run id.
    ///
    /// # Errors
    ///
    /// As [`run_node`](Self::run_node), and additionally when this node was not
    /// given the ability to invoke children.
    pub async fn run_node_with(
        &self,
        child: &str,
        input: Value,
        options: crate::child::RunNodeOptions,
    ) -> Result<Value> {
        let invoker = self.children.as_ref().ok_or_else(|| {
            crate::error::GraphError::InvalidGraph(
                "this node cannot invoke other nodes: no child invoker was attached".to_string(),
            )
        })?;
        invoker.run(child, input, options, self).await
    }

    /// Get a value from state
    pub fn get(&self, key: &str) -> Option<&Value> {
        self.state.get(key)
    }

    /// Get a value from state as a specific type
    pub fn get_as<T: serde::de::DeserializeOwned>(&self, key: &str) -> Option<T> {
        self.state.get(key).and_then(|v| serde_json::from_value(v.clone()).ok())
    }

    /// Report progress, resetting the idle timeout counter.
    ///
    /// Nodes performing long-running work should call this periodically to
    /// prevent the idle timeout from firing. If no progress handle is attached
    /// (e.g., when no idle timeout is configured), this is a no-op.
    ///
    /// # Example
    ///
    /// ```rust,ignore
    /// async fn execute(&self, ctx: &NodeContext) -> Result<NodeOutput> {
    ///     for chunk in large_dataset.chunks(100) {
    ///         process(chunk).await;
    ///         ctx.report_progress(); // reset idle timeout
    ///     }
    ///     Ok(NodeOutput::new())
    /// }
    /// ```
    pub fn report_progress(&self) {
        if let Some(handle) = &self.progress_handle {
            handle.report_progress();
        }
    }

    /// Attach a progress handle for idle timeout tracking.
    ///
    /// This is called by the executor before running a node with an idle timeout
    /// policy. Nodes do not need to call this directly.
    pub fn set_progress_handle(&mut self, handle: ProgressHandle) {
        self.progress_handle = Some(handle);
    }

    /// Get a reference to the attached progress handle, if any.
    pub fn progress_handle(&self) -> Option<&ProgressHandle> {
        self.progress_handle.as_ref()
    }
}

/// Output from a node execution
#[derive(Default)]
pub struct NodeOutput {
    /// State updates to apply
    pub updates: HashMap<String, Value>,
    /// Optional interrupt request
    pub interrupt: Option<Interrupt>,
    /// Custom stream events
    pub events: Vec<StreamEvent>,
    /// Nodes to run next, replacing this node's declared outgoing edges.
    pub goto: Option<Vec<String>>,
    /// Nodes of the *parent* graph to run next, when this graph is a subgraph.
    ///
    /// A node deep in a nested graph can end its own graph and hand control to a
    /// node of the graph that holds it.
    pub goto_parent: Option<Vec<String>>,
}

impl NodeOutput {
    /// Create a new empty output
    pub fn new() -> Self {
        Self::default()
    }

    /// Names the nodes to run next, replacing this node's declared edges.
    ///
    /// A conditional edge fixes its targets when the graph is built. This does
    /// not: a node reads state and names any node in the graph, including one it
    /// has no edge to. Naming [`END`](crate::edge::END) stops the branch.
    ///
    /// The declared edges from this node do not also fire. Setting no goto leaves
    /// the declared edges in charge, which is the default.
    ///
    /// # Example
    ///
    /// ```
    /// use data_graph::node::NodeOutput;
    /// use serde_json::json;
    ///
    /// // Write state and choose the next node in one step.
    /// let output = NodeOutput::new()
    ///     .with_update("risk", json!("high"))
    ///     .with_goto(["escalate"]);
    /// assert_eq!(output.goto.as_deref(), Some(&["escalate".to_string()][..]));
    /// ```
    /// Names nodes of the *parent* graph to run next.
    ///
    /// Only meaningful inside a [`SubgraphNode`](crate::subgraph::SubgraphNode).
    /// The subgraph finishes, its output channels are projected out as usual, and
    /// the parent continues at the named nodes rather than following the
    /// subgraph node's own edges. This is the counterpart to LangGraph's
    /// `Command(goto=..., graph=Command.PARENT)`.
    ///
    /// A name the parent does not hold fails the run with
    /// [`GraphError::UnknownRouteTarget`](crate::error::GraphError::UnknownRouteTarget),
    /// checked by the parent, which is the only side that knows its own nodes.
    ///
    /// # Example
    ///
    /// ```
    /// use data_graph::node::NodeOutput;
    /// use serde_json::json;
    ///
    /// // Inside a subgraph: give up, and let the parent's escalation path run.
    /// let output = NodeOutput::new()
    ///     .with_update("reason", json!("no confident answer"))
    ///     .with_goto_parent(["escalate"]);
    /// assert_eq!(output.goto_parent.as_deref(), Some(&["escalate".to_string()][..]));
    /// ```
    pub fn with_goto_parent<I, S>(mut self, targets: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.goto_parent = Some(targets.into_iter().map(Into::into).collect());
        self
    }

    pub fn with_goto<I, S>(mut self, targets: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.goto = Some(targets.into_iter().map(Into::into).collect());
        self
    }

    /// Add a state update
    pub fn with_update(mut self, key: &str, value: impl Into<Value>) -> Self {
        self.updates.insert(key.to_string(), value.into());
        self
    }

    /// Add multiple state updates
    pub fn with_updates(mut self, updates: HashMap<String, Value>) -> Self {
        self.updates.extend(updates);
        self
    }

    /// Set an interrupt
    pub fn with_interrupt(mut self, interrupt: Interrupt) -> Self {
        self.interrupt = Some(interrupt);
        self
    }

    /// Add a custom stream event
    pub fn with_event(mut self, event: StreamEvent) -> Self {
        self.events.push(event);
        self
    }

    /// This output as the events a streamed node ends on.
    ///
    /// A node that implements [`Node::execute_stream`] yields them last: the executor takes
    /// the node's updates, route and interrupt from its stream.
    pub fn into_stream_events(self, node: &str) -> Vec<StreamEvent> {
        let mut events = self.events;
        if let Some(targets) = self.goto {
            events.push(StreamEvent::route_dispatched(node, targets));
        }
        if let Some(interrupt) = self.interrupt {
            events.push(match interrupt {
                Interrupt::Dynamic { message, data, response_schema, .. } => {
                    StreamEvent::NodeInterrupt {
                        node: node.to_string(),
                        message,
                        data,
                        response_schema,
                    }
                }
                other => StreamEvent::node_interrupt(node, &other.to_string(), None),
            });
        }
        events.push(StreamEvent::Updates { node: node.to_string(), updates: self.updates });
        events
    }

    /// Create output that triggers a dynamic interrupt
    pub fn interrupt(message: &str) -> Self {
        Self::new().with_interrupt(crate::interrupt::interrupt(message))
    }

    /// Create output that triggers a dynamic interrupt with data
    pub fn interrupt_with_data(message: &str, data: Value) -> Self {
        Self::new().with_interrupt(crate::interrupt::interrupt_with_data(message, data))
    }

    /// Declares the JSON Schema the answer to this output's dynamic interrupt must
    /// satisfy; checked when the run resumes, before the node runs again.
    ///
    /// # Example
    ///
    /// ```
    /// use data_graph::node::{NodeContext, NodeOutput};
    /// use serde_json::json;
    ///
    /// async fn review(ctx: NodeContext) -> data_graph::Result<NodeOutput> {
    ///     match ctx.resume_value() {
    ///         Some(answer) if answer["approved"] == true => Ok(NodeOutput::new()),
    ///         Some(_) => Ok(NodeOutput::new().with_goto(["rejected"])),
    ///         None => Ok(NodeOutput::interrupt("approve this refund?").with_response_schema(json!({
    ///             "type": "object",
    ///             "properties": { "approved": { "type": "boolean" } },
    ///             "required": ["approved"]
    ///         }))),
    ///     }
    /// }
    /// ```
    #[must_use]
    pub fn with_response_schema(mut self, schema: Value) -> Self {
        self.interrupt = self.interrupt.map(|interrupt| interrupt.with_response_schema(schema));
        self
    }
}

/// A node in the graph
#[async_trait]
pub trait Node: Send + Sync {
    /// Node identifier
    fn name(&self) -> &str;

    /// Human-readable purpose shown by generic workflow inspectors.
    fn description(&self) -> &str {
        "Graph workflow node"
    }

    /// Whether a call depends on state outside the graph or can change that state.
    /// Stateful calls bypass result caching and use the governed ledger for recovery.
    fn is_stateful(&self) -> bool {
        false
    }

    /// What kind of step this node is, as a workflow observer labels it in
    /// [`CompiledGraph::shape`](crate::graph::CompiledGraph::shape) (spec 3.3 §12).
    ///
    /// Defaults to [`NodeKind::Other`](crate::shape::NodeKind::Other).
    ///
    /// # Example
    ///
    /// ```
    /// use data_graph::node::{FunctionNode, Node, NodeOutput};
    /// use data_graph::shape::NodeKind;
    ///
    /// let node = FunctionNode::new("receipt", |_ctx| async { Ok(NodeOutput::new()) });
    /// assert_eq!(node.kind(), NodeKind::Function);
    /// ```
    fn kind(&self) -> crate::shape::NodeKind {
        crate::shape::NodeKind::Other
    }

    /// The call this node makes, as an approver sees it and as its record binds it, when
    /// the node is governed (spec 3.3 §12, §7.1).
    ///
    /// The value is shown in full on the decision and its
    /// [`json_digest`](crate::action_ledger::json_digest) is part of the call's action-ledger key, so a
    /// fork whose call is unchanged is answered from the record. `None`, the default,
    /// binds the call to the whole state the node reads.
    ///
    /// # Example
    ///
    /// ```
    /// use data_graph::node::{Node, NodeContext, NodeOutput};
    /// use serde_json::{Value, json};
    ///
    /// struct Charge;
    ///
    /// #[async_trait::async_trait]
    /// impl Node for Charge {
    ///     fn name(&self) -> &str {
    ///         "pay"
    ///     }
    ///     fn call_args(&self, ctx: &NodeContext) -> Option<Value> {
    ///         Some(json!({ "amountCents": ctx.get("amountCents").cloned()? }))
    ///     }
    ///     async fn execute(&self, _ctx: &NodeContext) -> data_graph::Result<NodeOutput> {
    ///         Ok(NodeOutput::new())
    ///     }
    /// }
    /// ```
    fn call_args(&self, _ctx: &NodeContext) -> Option<Value> {
        None
    }

    /// Whether this node acts in `ctx`, asked before a governed node's call is authorized
    /// (spec 3.3 §12, §7.4).
    ///
    /// `Ok(false)` means the node does nothing here, such as an action node whose condition
    /// is false: a governed node then completes with no writes, and no decision is created
    /// for a call that would not run. An error means the node cannot act, such as an HTTP
    /// node whose request cannot be built: a governed node then fails with that error
    /// without asking anyone. The default is `Ok(true)`.
    ///
    /// # Errors
    ///
    /// Returns why the node cannot act in `ctx`.
    ///
    /// # Example
    ///
    /// ```
    /// use data_graph::node::{Node, NodeContext, NodeOutput};
    ///
    /// struct Refund;
    ///
    /// #[async_trait::async_trait]
    /// impl Node for Refund {
    ///     fn name(&self) -> &str {
    ///         "refund"
    ///     }
    ///     fn will_act(&self, ctx: &NodeContext) -> data_graph::Result<bool> {
    ///         Ok(ctx.get("refund_due").and_then(|due| due.as_bool()).unwrap_or(false))
    ///     }
    ///     async fn execute(&self, _ctx: &NodeContext) -> data_graph::Result<NodeOutput> {
    ///         Ok(NodeOutput::new())
    ///     }
    /// }
    /// ```
    fn will_act(&self, _ctx: &NodeContext) -> Result<bool> {
        Ok(true)
    }

    /// The graph this node runs, when it is a subgraph, so a workflow observer finds the
    /// governed nodes inside it (spec 3.3 §12). The default is `None`.
    ///
    /// # Example
    ///
    /// ```
    /// use data_graph::node::{FunctionNode, Node, NodeOutput};
    ///
    /// let node = FunctionNode::new("receipt", |_ctx| async { Ok(NodeOutput::new()) });
    /// assert!(node.subgraph().is_none());
    /// ```
    fn subgraph(&self) -> Option<&crate::graph::CompiledGraph> {
        None
    }

    /// Runs exactly `args`: an approver's edit of [`Node::call_args`] (spec 3.3 §7.1, §7.5).
    ///
    /// Called instead of [`Node::execute`] when an approver edited a governed node's call.
    /// It must send the call it is given and nothing else.
    ///
    /// # Errors
    ///
    /// The default returns [`GovernedError::EditUnsupported`](crate::governed::GovernedError::EditUnsupported):
    /// the node cannot run an edited call, so the edited call is refused and nothing runs.
    ///
    /// # Example
    ///
    /// ```
    /// use data_graph::node::{Node, NodeContext, NodeOutput};
    /// use serde_json::Value;
    ///
    /// struct Charge;
    ///
    /// #[async_trait::async_trait]
    /// impl Node for Charge {
    ///     fn name(&self) -> &str {
    ///         "pay"
    ///     }
    ///     async fn execute(&self, _ctx: &NodeContext) -> data_graph::Result<NodeOutput> {
    ///         Ok(NodeOutput::new())
    ///     }
    ///     async fn run_call(&self, _ctx: &NodeContext, args: Value) -> data_graph::Result<NodeOutput> {
    ///         Ok(NodeOutput::new().with_update("charged", args["amountCents"].clone()))
    ///     }
    /// }
    /// ```
    async fn run_call(&self, _ctx: &NodeContext, _args: Value) -> Result<NodeOutput> {
        Err(crate::governed::GovernedError::EditUnsupported { node: self.name().to_string() }
            .into())
    }

    /// Execute the node and return state updates
    async fn execute(&self, ctx: &NodeContext) -> Result<NodeOutput>;

    /// Rejects a node that cannot execute, before the graph runs.
    ///
    /// Called for every node by [`StateGraph::compile`](crate::graph::StateGraph::compile), so a configuration whose
    /// backend is unavailable fails while the graph is being built rather than
    /// part-way through a run, when earlier nodes may already have had side effects.
    ///
    /// # Errors
    ///
    /// Returns an error describing what is unavailable. The default accepts the node.
    /// Checks this node against the schema of the graph that holds it.
    ///
    /// Called by [`StateGraph::compile`](crate::graph::StateGraph::compile) for
    /// every node, so a node that has requirements on its parent states them
    /// before anything runs. Defaults to accepting any parent.
    ///
    /// [`SubgraphNode`](crate::subgraph::SubgraphNode) uses this to reject a
    /// channel mapping that names a channel neither side declares.
    fn validate_against(&self, _parent: &crate::state::StateSchema) -> Result<()> {
        Ok(())
    }

    fn validate(&self) -> Result<()> {
        Ok(())
    }

    /// Streams execution events for this node.
    ///
    /// An implementation must report the node's state updates by yielding a
    /// [`StreamEvent::Updates`] event, because a streaming executor takes the
    /// updates from this stream rather than executing the node a second time.
    /// The default implementation wraps [`Node::execute`] and does so.
    fn execute_stream<'a>(
        &'a self,
        ctx: &'a NodeContext,
    ) -> Pin<Box<dyn futures::Stream<Item = Result<StreamEvent>> + Send + 'a>> {
        let name = self.name().to_string();
        Box::pin(async_stream::stream! {
            match self.execute(ctx).await {
                Ok(output) => {
                    for event in output.into_stream_events(&name) {
                        yield Ok(event);
                    }
                }
                Err(e) => yield Err(e),
            }
        })
    }
}

/// Type alias for boxed node
pub type BoxedNode = Box<dyn Node>;

/// Type alias for async function signature
pub type AsyncNodeFn = Box<
    dyn Fn(NodeContext) -> Pin<Box<dyn Future<Output = Result<NodeOutput>> + Send>> + Send + Sync,
>;

/// Function node - wraps an async function as a node
pub struct FunctionNode {
    name: String,
    func: AsyncNodeFn,
}

impl FunctionNode {
    /// Create a new function node
    pub fn new<F, Fut>(name: &str, func: F) -> Self
    where
        F: Fn(NodeContext) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<NodeOutput>> + Send + 'static,
    {
        Self { name: name.to_string(), func: Box::new(move |ctx| Box::pin(func(ctx))) }
    }
}

#[async_trait]
impl Node for FunctionNode {
    fn name(&self) -> &str {
        &self.name
    }

    fn kind(&self) -> crate::shape::NodeKind {
        crate::shape::NodeKind::Function
    }

    async fn execute(&self, ctx: &NodeContext) -> Result<NodeOutput> {
        // The closure takes an owned context, so everything the executor attached
        // is carried across by cloning it.
        (self.func)(ctx.clone()).await
    }
}

/// Passthrough node - just passes state through unchanged
pub struct PassthroughNode {
    name: String,
}

impl PassthroughNode {
    /// Create a new passthrough node
    pub fn new(name: &str) -> Self {
        Self { name: name.to_string() }
    }
}

#[async_trait]
impl Node for PassthroughNode {
    fn name(&self) -> &str {
        &self.name
    }

    async fn execute(&self, _ctx: &NodeContext) -> Result<NodeOutput> {
        Ok(NodeOutput::new())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn test_function_node() {
        let node = FunctionNode::new("test", |_ctx| async {
            Ok(NodeOutput::new().with_update("result", serde_json::json!("success")))
        });

        assert_eq!(node.name(), "test");

        let ctx = NodeContext::new(State::new(), ExecutionConfig::default(), 0);
        let output = node.execute(&ctx).await.unwrap();

        assert_eq!(output.updates.get("result"), Some(&serde_json::json!("success")));
    }

    #[tokio::test]
    async fn test_passthrough_node() {
        let node = PassthroughNode::new("pass");
        let ctx = NodeContext::new(State::new(), ExecutionConfig::default(), 0);
        let output = node.execute(&ctx).await.unwrap();

        assert!(output.updates.is_empty());
        assert!(output.interrupt.is_none());
    }

    #[test]
    fn test_node_output_builder() {
        let output = NodeOutput::new().with_update("a", 1).with_update("b", "hello");

        assert_eq!(output.updates.get("a"), Some(&serde_json::json!(1)));
        assert_eq!(output.updates.get("b"), Some(&serde_json::json!("hello")));
    }
}
