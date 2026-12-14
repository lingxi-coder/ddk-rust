use crate::events::TurnEvents;
use crate::{OutputEvent, OutputStream, OutputTurnScope};
use harness_runtime::CostSnapshot;
use lingxi_core::host::orchestrator::TerminalApiErrorMessage;
use lingxi_core::types::utf16_json::Utf16JsonProjection;
use lingxi_core::types::{MessageId, ToolUseId};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};

pub(crate) type ProgressObserver = Arc<dyn Fn() + Send + Sync>;

pub(crate) struct TurnOutput {
    pub(crate) scope: OutputTurnScope,
    events: Option<Arc<TurnEvents>>,
    progress: Option<ProgressObserver>,
    reply: Mutex<ReplyState>,
}

#[derive(Default)]
struct ReplyState {
    message_id: Option<MessageId>,
    display: HashMap<MessageId, Utf16JsonProjection>,
    terminal_error: Option<String>,
}

pub(crate) struct TurnOutputResult {
    pub(crate) message_id: Option<MessageId>,
    pub(crate) display_text: Option<Utf16JsonProjection>,
    pub(crate) terminal_error: Option<String>,
}

impl TurnOutput {
    pub(crate) fn take_result(&self) -> TurnOutputResult {
        let mut reply = self.reply.lock().unwrap();
        let message_id = reply.message_id.take();
        TurnOutputResult {
            message_id,
            display_text: message_id.and_then(|id| reply.display.remove(&id)),
            terminal_error: reply.terminal_error.take(),
        }
    }

    fn activity(&self) {
        if let Some(progress) = &self.progress {
            progress();
        }
    }

    fn emit(&self, event: impl FnOnce() -> OutputEvent) {
        if let Some(events) = &self.events {
            events.event(event);
        }
    }
}

#[derive(Default)]
pub(crate) struct AgentOutput {
    turn: Mutex<Option<Arc<TurnOutput>>>,
}

pub(crate) struct ActiveTurn<'a> {
    sink: &'a AgentOutput,
    pub(crate) output: Arc<TurnOutput>,
}

impl Drop for ActiveTurn<'_> {
    fn drop(&mut self) {
        self.sink.turn.lock().unwrap().take();
    }
}

impl AgentOutput {
    pub(crate) fn begin(
        &self,
        events: Option<Arc<TurnEvents>>,
        progress: Option<ProgressObserver>,
    ) -> ActiveTurn<'_> {
        let output = Arc::new(TurnOutput {
            scope: OutputTurnScope::default(),
            events,
            progress,
            reply: Mutex::new(ReplyState::default()),
        });
        *self.turn.lock().unwrap() = Some(Arc::clone(&output));
        ActiveTurn { sink: self, output }
    }

    fn current(&self) -> Option<Arc<TurnOutput>> {
        self.turn
            .lock()
            .unwrap()
            .as_ref()
            .filter(|turn| turn.scope.is_current())
            .cloned()
    }

    fn emit(&self, event: impl FnOnce() -> OutputEvent) {
        if let Some(turn) = self.current() {
            turn.emit(event);
        }
    }
}

#[async_trait::async_trait]
impl OutputStream for AgentOutput {
    fn wants_live_text(&self) -> bool {
        self.current().is_some_and(|turn| turn.events.is_some())
    }

    fn note_model_activity(&self) {
        if let Some(turn) = self.current() {
            turn.activity();
        }
    }

    async fn emit_live_text(&self, text: &str, exact_units: Option<&[u16]>) {
        if let Some(events) = self.current().and_then(|turn| turn.events.clone()) {
            match exact_units {
                Some(units) => events.text(units.iter().copied()),
                None => events.text(text.encode_utf16()),
            }
        }
    }

    async fn emit_text(&self, text: &Utf16JsonProjection) {
        if let Some(turn) = self.current() {
            turn.activity();
            if let Some(events) = &turn.events {
                if let Some(units) = text.string_units("") {
                    events.text(units.into_iter());
                } else {
                    events.event(|| OutputEvent::Text { text: text.clone() });
                }
            }
        }
    }

    async fn emit_assistant_message_identity(&self, message_id: &MessageId) {
        if let Some(turn) = self.current() {
            turn.reply.lock().unwrap().message_id = Some(*message_id);
            turn.emit(|| OutputEvent::MessageIdentity {
                message_id: *message_id,
            });
        }
    }

    async fn emit_message_retracted(&self, message_id: &MessageId) {
        if let Some(turn) = self.current() {
            {
                let mut reply = turn.reply.lock().unwrap();
                reply.display.remove(message_id);
                if reply.message_id.as_ref() == Some(message_id) {
                    reply.message_id = None;
                }
            }
            turn.emit(|| OutputEvent::MessageRetracted {
                message_id: *message_id,
            });
        }
    }

    async fn observe_assistant_display_text(
        &self,
        message_id: &MessageId,
        text: &Utf16JsonProjection,
    ) {
        if let Some(turn) = self.current() {
            turn.reply
                .lock()
                .unwrap()
                .display
                .insert(*message_id, text.clone());
        }
    }

    async fn emit_system_notice(&self, body: &Utf16JsonProjection, is_error: bool) {
        self.emit(|| OutputEvent::SystemNotice {
            body: body.clone(),
            is_error,
        });
    }

    async fn emit_terminal_api_error_message(&self, message: &TerminalApiErrorMessage) {
        if let Ok(body) = message.message.subprojection("/content/0/text") {
            self.emit_system_notice(&body, message.notify_terminal_error)
                .await;
        }
        if message.notify_terminal_error {
            self.emit_terminal_api_error(
                message.api_error_status,
                &message.terminal_reason,
                &message.stop_reason,
            )
            .await;
        }
    }

    async fn emit_terminal_api_error(
        &self,
        api_error_status: Option<u16>,
        terminal_reason: &str,
        stop_reason: &str,
    ) {
        if let Some(turn) = self.current() {
            turn.reply.lock().unwrap().terminal_error = Some(terminal_reason.to_owned());
            turn.emit(|| OutputEvent::TerminalApiError {
                api_error_status,
                terminal_reason: terminal_reason.to_owned(),
                stop_reason: stop_reason.to_owned(),
            });
        }
    }

    async fn emit_tool_call(&self, id: &ToolUseId, tool: &str, input: &Utf16JsonProjection) {
        if let Some(turn) = self.current() {
            turn.activity();
            turn.emit(|| OutputEvent::ToolCall {
                id: id.clone(),
                tool: tool.to_owned(),
                input: input.clone(),
            });
        }
    }

    async fn emit_tool_result(
        &self,
        id: &ToolUseId,
        tool: &str,
        model_text: &Utf16JsonProjection,
        result: &Utf16JsonProjection,
        _mcp_meta: Option<&Utf16JsonProjection>,
    ) {
        if let Some(turn) = self.current() {
            turn.activity();
            turn.emit(|| OutputEvent::ToolResult {
                id: id.clone(),
                tool: tool.to_owned(),
                model_text: model_text.clone(),
                result: result.clone(),
            });
        }
    }

    async fn emit_end_turn(&self, stop_reason: &str, cost: &CostSnapshot) {
        self.emit(|| OutputEvent::EndTurn {
            stop_reason: stop_reason.to_owned(),
            cost: cost.clone(),
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::CancellationToken;

    #[tokio::test]
    async fn prior_tool_workers_cannot_publish_into_a_later_turn() {
        let sink = Arc::new(AgentOutput::default());
        let old = sink.begin(None, None);
        let stale_scope = old.output.scope.clone();
        drop(old);

        let events = Arc::new(TurnEvents::new(CancellationToken::new()));
        let current = sink.begin(Some(events.clone()), None);
        let stale_sink = Arc::clone(&sink);
        tokio::spawn(OutputTurnScope::run(Some(stale_scope), async move {
            stale_sink
                .emit_tool_call(&ToolUseId::from("old"), "lookup", &"old".into())
                .await;
        }))
        .await
        .unwrap();
        OutputTurnScope::run(Some(current.output.scope.clone()), async {
            sink.emit_tool_call(&ToolUseId::from("current"), "lookup", &"new".into())
                .await;
        })
        .await;
        let event = events.recv().await.unwrap();
        assert!(
            matches!(*event, OutputEvent::ToolCall { id, .. } if id == ToolUseId::from("current"))
        );
    }
}
