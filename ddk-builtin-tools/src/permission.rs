//! Asking a person through DDK when LingXi's policy wants to know.

use std::sync::{Arc, Mutex, PoisonError};

use async_trait::async_trait;
use ddk_core::{
    AdkError, ApprovalScope, Tool, ToolApproval, ToolConfirmationDecision, ToolConfirmationRequest,
    ToolContext, ToolGate,
};
use lingxi_core::host::permission_gate::{
    PermissionCheckContext, PermissionDecision, PermissionGate, PermissionOutcome,
};
use lingxi_core::types::utf16_json::Utf16JsonProjection;
use serde_json::Value;

use crate::json::projection;

/// What the model reads when a person declines a call and says nothing about it: LingXi's
/// `REJECT_MESSAGE`.
const REJECTED: &str = "The user doesn't want to proceed with this tool use. The tool use was rejected (eg. if it was a file edit, the new_string was NOT written to the file). STOP what you are doing and wait for the user to tell you how to proceed.";

tokio::task_local! {
    /// The call that is running. The policy asks from inside of it.
    static CALL: Arc<Call>;
}

/// A tool call, for what asks about it.
pub(crate) struct Call {
    ctx: Arc<dyn ToolContext>,
    /// What a person is asked, if one is.
    request: ToolConfirmationRequest,
    state: Mutex<State>,
}

#[derive(Default)]
struct State {
    held: Option<(ToolConfirmationRequest, String)>,
    failed: Option<AdkError>,
}

/// How the asking went, apart from an answer.
pub(crate) enum Asked {
    /// There is no answer yet, and the call waits for one.
    Waiting(Box<ToolConfirmationRequest>, String),
    /// Nobody could be asked.
    Failed(AdkError),
}

impl Call {
    /// The call of `tool` with `args`, as the model made it.
    pub(crate) fn new(ctx: Arc<dyn ToolContext>, tool: &dyn Tool, args: Value) -> Arc<Self> {
        let request = ToolConfirmationRequest::for_tool(tool, args)
            .with_function_call_id(ctx.function_call_id())
            .with_acting_context(ctx.acting_context());
        Arc::new(Self { ctx, request, state: Mutex::default() })
    }

    /// Runs `work` as this call.
    pub(crate) async fn run<T>(self: Arc<Self>, work: impl Future<Output = T>) -> T {
        CALL.scope(self, work).await
    }

    pub(crate) fn asked(&self) -> Option<Asked> {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(error) = state.failed.take() {
            return Some(Asked::Failed(error));
        }
        let (request, reason) = state.held.take()?;
        Some(Asked::Waiting(Box::new(request), reason))
    }

    async fn ask(&self, reason: Option<String>) -> PermissionOutcome {
        let refused = |reason: &str| PermissionOutcome::Deny { reason: reason.into() };
        let ctx = self.ctx.as_ref();
        let Some(config) = ctx.run_config() else {
            return refused(REJECTED);
        };
        let request = &self.request;
        let reason = reason.unwrap_or_else(|| format!("{} asks for permission", request.tool_name));
        let scope = ApprovalScope::new(ctx.app_name(), ctx.user_id(), ctx.session_id());
        let gate = ToolGate::new(config, ctx.agent_name(), ctx.invocation_id(), scope)
            .with_acting_context(ctx.acting_context());
        let mut state = match ddk_core::confirm_tool_call(&gate, request, &reason).await {
            Ok(Some(approval)) => return answer(approval),
            Ok(None) => State { held: Some((request.clone(), reason)), failed: None },
            Err(error) => State { held: None, failed: Some(error) },
        };
        std::mem::swap(&mut *self.state.lock().unwrap_or_else(PoisonError::into_inner), &mut state);
        // The tool must not run now. What the model reads is decided by `asked`.
        refused(REJECTED)
    }
}

fn answer(approval: ToolApproval) -> PermissionOutcome {
    if approval.decision == ToolConfirmationDecision::Deny {
        let reason = approval.message.filter(|message| !message.trim().is_empty());
        return PermissionOutcome::Deny {
            reason: reason.map_or_else(|| REJECTED.into(), Utf16JsonProjection::from),
        };
    }
    PermissionOutcome::Allow {
        updated_input: approval.edited_args.as_ref().and_then(projection),
        permission_updates: Vec::new(),
        decision_classification: None,
    }
}

/// The end of LingXi's policy that asks a person.
pub(crate) struct AskThroughDdk;

#[async_trait]
impl PermissionGate for AskThroughDdk {
    async fn check(&self, name: &str, input: &Utf16JsonProjection) -> PermissionDecision {
        match self.check_with_context(name, input, &PermissionCheckContext::default()).await {
            PermissionOutcome::Deny { reason } => PermissionDecision::Deny { reason },
            _ => PermissionDecision::Allow,
        }
    }

    async fn check_with_context(
        &self,
        name: &str,
        _input: &Utf16JsonProjection,
        ctx: &PermissionCheckContext,
    ) -> PermissionOutcome {
        let reason =
            ctx.decision_reason.as_ref().and_then(|reason| reason.string_at("").map(str::to_owned));
        match CALL.try_with(Arc::clone) {
            Ok(call) if call.request.tool_name == name => call.ask(reason).await,
            // A command that already runs in the sandbox asks for a connection. It cannot be
            // held until a person has answered.
            _ => PermissionOutcome::Deny {
                reason: format!("Permission to use {name} has been denied.").into(),
            },
        }
    }
}
