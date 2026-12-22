//! A graph's governed nodes, decided and recorded where its caller's tool calls are.

use std::sync::Arc;

use async_trait::async_trait;
use data_graph::action_ledger::{self as graph_ledger, ActionLedgerError, NodeEffect};
use data_graph::governed::{ApprovalDecision, ApprovalRequest, NodeApproval};
use ddk_core::{
    ActionLedger, ActionOutcome, ActionRecord, AdkError, GovernedCall, ToolAuthorization,
    ToolEffect, ToolOrigin,
};
use serde_json::Value;

use super::GraphCaller;

/// Puts a governed node's call through the policy and approvals of the run's caller, under
/// the node's name.
pub(super) struct CallerApproval(pub(super) Arc<GraphCaller>);

#[async_trait]
impl NodeApproval for CallerApproval {
    /// Decisions come from the caller's run config, so the answer a resumed graph was given
    /// is not one.
    async fn decide(
        &self,
        request: &ApprovalRequest,
        _answer: Option<&Value>,
    ) -> data_graph::Result<ApprovalDecision> {
        let mut call =
            GovernedCall::new(&request.node, &request.operation_id, request.args.clone())
                .with_effect(tool_effect(request.effect))
                .requiring_confirmation(
                    request.declaration["governed"]["requiresApproval"] == true,
                );
        call.origin = Some(ToolOrigin::new("graph", &request.declaration, None));
        let decision = ddk_core::authorize_tool_call(&self.0.gate(), call)
            .await
            .map_err(|error| self.0.fail(&request.node, error))?;
        Ok(match decision {
            ToolAuthorization::Execute { args, .. } => ApprovalDecision::Execute { args },
            ToolAuthorization::Refuse { reason, .. } => ApprovalDecision::Refuse { reason },
            ToolAuthorization::Pending { request, .. } => {
                self.0.hold([request]);
                ApprovalDecision::Pending
            }
        })
    }
}

/// Keeps a graph's calls in the ledger of the run's caller, so one store answers both.
#[derive(Debug)]
pub(super) struct CallerLedger(pub(super) Arc<dyn ActionLedger>);

#[async_trait]
impl graph_ledger::ActionLedger for CallerLedger {
    async fn begin(&self, record: &graph_ledger::ActionRecord) -> Result<(), ActionLedgerError> {
        let core = ActionRecord {
            key: record.key.clone(),
            tool_name: record.node_name.clone(),
            args_digest: record.args_digest.clone(),
            effect: tool_effect(record.effect),
            started_at: record.started_at,
            outcome: None,
            completed_at: None,
        };
        self.0.begin(&core).await.map_err(|error| ledger_error(&record.key, error))
    }

    async fn complete(
        &self,
        key: &str,
        outcome: graph_ledger::ActionOutcome,
    ) -> Result<(), ActionLedgerError> {
        let outcome = match outcome {
            graph_ledger::ActionOutcome::Succeeded { result_digest } => {
                ActionOutcome::Succeeded { result_digest }
            }
            graph_ledger::ActionOutcome::Failed { error } => ActionOutcome::Failed { error },
            _ => return Err(ActionLedgerError::Storage("unknown call outcome".to_string())),
        };
        self.0.complete(key, outcome).await.map_err(|error| ledger_error(key, error))
    }

    async fn get(
        &self,
        key: &str,
    ) -> Result<Option<graph_ledger::ActionRecord>, ActionLedgerError> {
        let Some(record) = self.0.get(key).await.map_err(|error| ledger_error(key, error))? else {
            return Ok(None);
        };
        Ok(Some(graph_ledger::ActionRecord {
            key: record.key,
            node_name: record.tool_name,
            args_digest: record.args_digest,
            effect: match record.effect {
                ToolEffect::ReadOnly => NodeEffect::ReadOnly,
                ToolEffect::Idempotent => NodeEffect::Idempotent,
                _ => NodeEffect::NonIdempotent,
            },
            started_at: record.started_at,
            // An outcome this version does not know reads as none, which a graph reports as
            // an unknown outcome instead of running the call again.
            outcome: record.outcome.and_then(|outcome| match outcome {
                ActionOutcome::Succeeded { result_digest } => {
                    Some(graph_ledger::ActionOutcome::Succeeded { result_digest })
                }
                ActionOutcome::Failed { error } => {
                    Some(graph_ledger::ActionOutcome::Failed { error })
                }
                _ => None,
            }),
            completed_at: record.completed_at,
        }))
    }
}

fn tool_effect(effect: NodeEffect) -> ToolEffect {
    match effect {
        NodeEffect::ReadOnly => ToolEffect::ReadOnly,
        NodeEffect::Idempotent => ToolEffect::Idempotent,
        _ => ToolEffect::NonIdempotent,
    }
}

fn ledger_error(key: &str, error: AdkError) -> ActionLedgerError {
    if error.code == ddk_core::action_ledger::duplicate_key_error(key).code {
        ActionLedgerError::DuplicateKey(key.to_string())
    } else {
        ActionLedgerError::Storage(error.to_string())
    }
}
