// Modified for Data Graph from ADK-Rust fa30cd6e. See README.md for attribution.
//! Human-in-the-loop interrupt types

use crate::governed::ApprovalRequest;
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Interrupt request from a node or configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum Interrupt {
    /// Interrupt before executing a node
    Before(String),
    /// Interrupt after executing a node
    After(String),
    /// Dynamic interrupt from within a node
    Dynamic {
        /// Message to display to the user
        message: String,
        /// Optional data for the interrupt
        data: Option<Value>,
        /// The pause's id, set by the executor when the node pauses: stable for one
        /// pause and bound to its thread, step, node and question ([`interrupt_id`]).
        /// Answer it with
        /// [`ExecutionConfig::with_resume_value`](crate::node::ExecutionConfig::with_resume_value)
        /// under this id.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        id: Option<String>,
        /// JSON Schema the answer must satisfy; an answer that does not is refused
        /// when the run resumes, before any node runs.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        response_schema: Option<Value>,
    },
}

impl Interrupt {
    /// The pause's id, for a dynamic interrupt the executor reported.
    ///
    /// # Example
    ///
    /// ```
    /// use data_graph::interrupt::interrupt;
    ///
    /// assert_eq!(interrupt("approve?").id(), None, "the executor assigns it");
    /// ```
    pub fn id(&self) -> Option<&str> {
        match self {
            Self::Dynamic { id, .. } => id.as_deref(),
            Self::Before(_) | Self::After(_) => None,
        }
    }

    /// The JSON Schema the answer must satisfy, when the interrupt declares one.
    pub fn response_schema(&self) -> Option<&Value> {
        match self {
            Self::Dynamic { response_schema, .. } => response_schema.as_ref(),
            Self::Before(_) | Self::After(_) => None,
        }
    }

    /// Declares the JSON Schema the answer to this dynamic interrupt must satisfy; a
    /// static gate is returned unchanged.
    ///
    /// # Example
    ///
    /// ```
    /// use data_graph::interrupt::interrupt;
    /// use serde_json::json;
    ///
    /// let pause = interrupt("approve the refund?").with_response_schema(json!({
    ///     "type": "object",
    ///     "properties": { "approved": { "type": "boolean" } },
    ///     "required": ["approved"]
    /// }));
    /// assert!(pause.response_schema().is_some());
    /// ```
    #[must_use]
    pub fn with_response_schema(mut self, schema: Value) -> Self {
        if let Self::Dynamic { response_schema, .. } = &mut self {
            *response_schema = Some(schema);
        }
        self
    }

    /// Gives a dynamic interrupt raised by `node` at `step` of `thread_id` its id, unless
    /// it has one.
    pub(crate) fn identify(&mut self, thread_id: &str, step: usize, node: &str) {
        if let Self::Dynamic { message, data, id, response_schema } = self
            && id.is_none()
        {
            *id = Some(interrupt_id(
                thread_id,
                step,
                node,
                message,
                data.as_ref(),
                response_schema.as_ref(),
            ));
        }
    }
}

/// The id of the pause `node` raised at `step` of `thread_id` with `message`, `data` and
/// `response_schema`: `int_` and 32 hex characters of a SHA-256 over all of them.
///
/// The same pause, re-raised because the run resumed without an answer, gets the same id;
/// a later pause — the node's next pass through a loop, or the same step asking about
/// other data — gets another, so an answer given to one pause never answers another. This
/// is how an approval binds to its call's fingerprint.
///
/// # Example
///
/// ```
/// use data_graph::interrupt::interrupt_id;
/// use serde_json::json;
///
/// let first = interrupt_id("t1", 3, "review", "approve?", Some(&json!({ "amount": 40 })), None);
/// assert!(first.starts_with("int_"));
/// assert_eq!(first, interrupt_id("t1", 3, "review", "approve?", Some(&json!({ "amount": 40 })), None));
/// assert_ne!(first, interrupt_id("t1", 3, "review", "approve?", Some(&json!({ "amount": 900 })), None));
/// assert_ne!(first, interrupt_id("t1", 7, "review", "approve?", Some(&json!({ "amount": 40 })), None));
/// ```
pub fn interrupt_id(
    thread_id: &str,
    step: usize,
    node: &str,
    message: &str,
    data: Option<&Value>,
    response_schema: Option<&Value>,
) -> String {
    use sha2::{Digest, Sha256};
    let canonical = serde_json::json!([thread_id, step, node, message, data, response_schema]);
    let digest = Sha256::digest(canonical.to_string().as_bytes());
    let hex: String = digest.iter().take(16).map(|byte| format!("{byte:02x}")).collect();
    format!("int_{hex}")
}

impl std::fmt::Display for Interrupt {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Before(node) => write!(f, "Interrupt before '{}'", node),
            Self::After(node) => write!(f, "Interrupt after '{}'", node),
            Self::Dynamic { message, .. } => write!(f, "Dynamic interrupt: {}", message),
        }
    }
}

/// Helper to create a dynamic interrupt from within a node
pub fn interrupt(message: &str) -> Interrupt {
    Interrupt::Dynamic { message: message.to_string(), data: None, id: None, response_schema: None }
}

/// Helper to create a dynamic interrupt with data
pub fn interrupt_with_data(message: &str, data: Value) -> Interrupt {
    Interrupt::Dynamic {
        message: message.to_string(),
        data: Some(data),
        id: None,
        response_schema: None,
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PendingGraphApproval {
    node: String,
    request: ApprovalRequest,
}

/// A persisted approval pause emitted by a graph.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GraphApprovalPause {
    /// Node awaiting host approval.
    pub node: String,
    /// The call the host is evaluating.
    pub request: ApprovalRequest,
    /// Thread to resume after a decision.
    pub thread_id: String,
    /// Checkpoint saved before the pause was reported.
    pub checkpoint_id: String,
}

impl GraphApprovalPause {
    /// Reserved custom-event and dynamic-interrupt marker for approval.
    pub const KIND: &str = "node_approval";

    /// Read a approval pause from a graph stream event.
    pub fn from_stream_event(event: &crate::stream::StreamEvent) -> Option<Self> {
        let crate::stream::StreamEvent::Custom { event_type, data, .. } = event else {
            return None;
        };
        (event_type == Self::KIND).then(|| serde_json::from_value(data.clone()).ok()).flatten()
    }

    /// Read a approval pause from an interrupted graph execution.
    ///
    /// Reads the first pause; [`Self::all_from_interrupted_execution`] reads every
    /// pause of the step.
    pub fn from_interrupted_execution(
        interrupted: &crate::error::InterruptedExecution,
    ) -> Option<Self> {
        Self::from_interrupt(
            &interrupted.interrupt,
            &interrupted.thread_id,
            &interrupted.checkpoint_id,
        )
    }

    /// Read every approval pause of an interrupted graph execution, in
    /// node-name order.
    pub fn all_from_interrupted_execution(
        interrupted: &crate::error::InterruptedExecution,
    ) -> Vec<Self> {
        interrupted
            .interrupts
            .iter()
            .filter_map(|interrupt| {
                Self::from_interrupt(interrupt, &interrupted.thread_id, &interrupted.checkpoint_id)
            })
            .collect()
    }

    /// Read a approval pause from one interrupt of the run that stopped
    /// at `checkpoint_id` on `thread_id`.
    pub fn from_interrupt(
        interrupt: &Interrupt,
        thread_id: &str,
        checkpoint_id: &str,
    ) -> Option<Self> {
        let (node, request) = pending_from_interrupt(interrupt)?;
        Some(Self {
            node,
            request,
            thread_id: thread_id.to_string(),
            checkpoint_id: checkpoint_id.to_string(),
        })
    }

    pub(crate) fn pending_interrupt(node: String, request: ApprovalRequest) -> Interrupt {
        Interrupt::Dynamic {
            message: Self::KIND.to_string(),
            data: Some(Self::pending_data(node, request)),
            id: None,
            response_schema: None,
        }
    }

    pub(crate) fn pending_data(node: String, request: ApprovalRequest) -> Value {
        serde_json::to_value(PendingGraphApproval { node, request }).unwrap_or(Value::Null)
    }
}

fn pending_from_interrupt(interrupt: &Interrupt) -> Option<(String, ApprovalRequest)> {
    let Interrupt::Dynamic { message, data, .. } = interrupt else { return None };
    if message != GraphApprovalPause::KIND {
        return None;
    }
    let pending: PendingGraphApproval = serde_json::from_value(data.clone()?).ok()?;
    Some((pending.node, pending.request))
}
