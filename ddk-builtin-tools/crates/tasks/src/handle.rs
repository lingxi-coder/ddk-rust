// Reduced from LingXi `harness-runtime/crates/tasks/src/handle.rs`: only what the tools here use.
//! `TaskRegistryHandle` trait impl for `TaskRegistry`.
//!
//! Bridges the `lingxi-traits` seam (string-typed wire format) to the
//! concrete `TaskRegistry` (typed `TaskType` + `TaskStatus`) so the six
//! `Task*` tools in `lingxi-tools` can dispatch without taking a cyclic dep
//! on `lingxi-tasks`.
//!
//! Task-type and task-status wire strings here are byte-aligned with the
//! locked constants in `lingxi-tools::builtin::task` (`TASK_TYPES` /
//! `TASK_STATUSES`).

use crate::id::TaskType;
use crate::registry::TaskRegistry;
use crate::state::{TaskState, TaskStatus};
use crate::task_trait::{TaskError, TaskSpawnInput};
use async_trait::async_trait;
use lingxi_core::host::task_registry::{
    AgentTaskFacts, FieldPresence, MonitorRegistration, TaskCreateInput, TaskListFilter,
    TaskOutputChunk, TaskRecord, TaskRegistryError, TaskRegistryHandle, TaskUpdatePatch,
};
use lingxi_core::types::utf16_json::{JsonValueView, Utf16JsonProjection};
use std::path::PathBuf;

fn task_type_from_wire(s: &str) -> Result<TaskType, TaskRegistryError> {
    Ok(match s {
        "local_bash" => TaskType::LocalBash,
        "local_agent" => TaskType::LocalAgent,
        "remote_agent" => TaskType::RemoteAgent,
        "in_process_teammate" => TaskType::InProcessTeammate,
        "local_workflow" => TaskType::LocalWorkflow,
        "monitor_mcp" => TaskType::MonitorMcp,
        "monitor" | "monitor_ws" => TaskType::Monitor,
        "mcp_task" => TaskType::McpTask,
        "dream" => TaskType::Dream,
        "auto_mode_scan" => TaskType::AutoModeScan,
        "local_fusion" => TaskType::LocalFusion,
        other => {
            return Err(TaskRegistryError::InvalidInput(format!(
                "unknown task_type '{other}'"
            )));
        }
    })
}

pub(crate) fn task_type_to_wire(t: TaskType) -> &'static str {
    match t {
        TaskType::LocalBash => "local_bash",
        TaskType::LocalAgent => "local_agent",
        TaskType::RemoteAgent => "remote_agent",
        TaskType::InProcessTeammate => "in_process_teammate",
        TaskType::LocalWorkflow => "local_workflow",
        TaskType::MonitorMcp => "monitor_mcp",
        TaskType::Monitor => "monitor_ws",
        TaskType::McpTask => "mcp_task",
        TaskType::Dream => "dream",
        TaskType::AutoModeScan => "auto_mode_scan",
        TaskType::LocalFusion => "local_fusion",
    }
}

fn status_from_wire(s: &str) -> Result<TaskStatus, TaskRegistryError> {
    Ok(match s {
        "pending" => TaskStatus::Pending,
        "running" => TaskStatus::Running,
        "paused" => TaskStatus::Paused,
        "completed" => TaskStatus::Completed,
        "failed" => TaskStatus::Failed,
        "killed" => TaskStatus::Killed,
        other => {
            return Err(TaskRegistryError::InvalidInput(format!(
                "unknown status '{other}'"
            )));
        }
    })
}

pub(crate) fn status_to_wire(s: TaskStatus) -> &'static str {
    match s {
        TaskStatus::Pending => "pending",
        TaskStatus::Running => "running",
        TaskStatus::Paused => "paused",
        TaskStatus::Completed => "completed",
        TaskStatus::Failed => "failed",
        TaskStatus::Killed => "killed",
    }
}

fn optional_string<T: Into<String>>(value: Option<T>) -> FieldPresence<String> {
    value.map_or(FieldPresence::Missing, |value| {
        FieldPresence::Value(value.into())
    })
}

fn optional_json_string(value: Option<String>) -> FieldPresence<serde_json::Value> {
    value.map_or(FieldPresence::Missing, |value| {
        FieldPresence::Value(serde_json::Value::String(value))
    })
}

fn agent_task_facts(state: &TaskState, source_order: usize) -> AgentTaskFacts {
    let base = state.base();
    let mut facts = AgentTaskFacts {
        source_order,
        parent_id: optional_json_string(base.creator_agent_id.map(|id| id.as_uuid().to_string())),
        row_description: FieldPresence::Value(base.description.clone()),

        ..AgentTaskFacts::default()
    };
    match state {
        TaskState::LocalAgent(agent) => {
            let exposed_id = agent.agent_id.as_uuid().to_string();
            facts.stable_agent_id = FieldPresence::Value(exposed_id.clone());
            facts.agent_type = FieldPresence::Value(agent.subagent_type.clone());
            facts.spawned_description = agent
                .spawned_description
                .clone()
                .map_or(FieldPresence::Missing, FieldPresence::Value);

            facts.spawned_by = agent.agent_spawn_provenance.hook_caller.clone();
            facts.hook_origin = agent.agent_spawn_provenance.hook_origin.clone();
            facts.is_idle = agent.agent_list_lifecycle.is_idle.clone();
            facts.finalizing = agent.agent_list_lifecycle.finalizing.clone();
            facts.keepalive_reasons = agent.agent_list_lifecycle.keepalive_reasons.clone();
            facts.activity_agent_id = FieldPresence::Value(exposed_id);
            facts.is_backgrounded = FieldPresence::Value(agent.is_backgrounded);
        }
        TaskState::InProcessTeammate(teammate) => {
            let stable_id = teammate.agent_id.as_uuid().to_string();
            facts.stable_agent_id = FieldPresence::Value(stable_id.clone());
            facts.resumable_agent_id = FieldPresence::Value(stable_id.clone());
            facts.teammate_id =
                optional_json_string(base.creator_teammate_name.as_ref().map(|name| {
                    match base
                        .creator_team_name
                        .as_deref()
                        .filter(|team| !team.is_empty())
                    {
                        Some(team) => format!("{name}@{team}"),
                        None => name.clone(),
                    }
                }));
            facts.name = optional_json_string(base.creator_teammate_name.clone());
            facts.team_name = optional_string(base.creator_team_name.clone());
            facts.child_model = optional_string(teammate.child_model.clone());
            facts.child_model_profile = optional_string(teammate.child_model_profile.clone());
            facts.agent_type = optional_string(teammate.spawned_agent_type.clone());
            facts.spawned_description = teammate
                .spawned_description
                .clone()
                .map_or(FieldPresence::Missing, FieldPresence::Value);

            facts.spawned_by = teammate.agent_spawn_provenance.hook_caller.clone();
            facts.hook_origin = teammate.agent_spawn_provenance.hook_origin.clone();
            facts.is_idle = FieldPresence::Value(teammate.is_idle);
            facts.awaiting_plan_approval =
                FieldPresence::Value(teammate.awaiting_plan_approval && !base.status.is_terminal());
            facts.activity_agent_id = FieldPresence::Value(stable_id);
        }
        TaskState::LocalBash(shell) => {
            facts.activity_agent_id = optional_string(
                base.creator_agent_id
                    .map(|agent_id| agent_id.as_uuid().to_string()),
            );
            facts.is_backgrounded = shell
                .is_backgrounded
                .map_or(FieldPresence::Missing, FieldPresence::Value);
        }
        TaskState::MonitorMcp(_) | TaskState::Monitor(_) => {
            facts.activity_agent_id = optional_string(
                base.creator_agent_id
                    .map(|agent_id| agent_id.as_uuid().to_string()),
            );
        }
        _ => {}
    }
    facts
}

pub(crate) fn state_to_record(s: &TaskState) -> TaskRecord {
    let b = s.base();
    let description = match s {
        TaskState::Monitor(monitor) => monitor.source_description.clone(),
        _ => b.description.clone(),
    };
    let started_at_ms = b
        .start_time
        .duration_since(std::time::UNIX_EPOCH)
        .ok()
        .and_then(|duration| u64::try_from(duration.as_millis()).ok());
    // Mirror claude-code `LocalShellTaskState.command`: `local_bash` and the
    // shell-event monitor (`monitor_ws`) both carry a shell command. `TaskStop`
    // prefers `command` over `description` for shell-backed tasks
    // (`stopTask.ts:97`); every other task type reports `None`.
    let command = match s {
        TaskState::LocalBash(bash) => Some(Utf16JsonProjection::from(bash.command.as_str())),
        TaskState::Monitor(monitor) if b.task_type == TaskType::LocalBash => {
            Some(monitor.command.clone())
        }
        _ => None,
    };
    // Per-task-type extras consumed by the `Stop` / `SubagentStop` hook
    // `background_tasks` builder (claude-code `Lic`). Each variant fills only the
    // subset claude-code's `switch (n.type)` sets; the rest stay `None`.
    // `local_agent` carries `agent_type` (← the dispatched subagent type, sourced
    // from the agent id's prefix label) + `is_backgrounded` (the `wA` filter
    // field); `monitor_mcp` carries `server` (← `server_name`); `local_workflow`
    // carries `name` (← `workflow_id`); `monitor_mcp` carries only `server`
    // (`MonitorMcpTaskState` watches resources, not one tool), while `mcp_task`
    // (`McpTaskState`) carries BOTH `server` and `tool`.
    // claude-code `task.agentId`, the input to `TaskStop`'s ownership guard
    // (`sut`). A `local_agent` reports its OWN id — NOT its creator, which is
    // the oracle's separate `ownerAgentId` and is not what `sut` reads. A
    // `local_bash` reports the agent that SPAWNED it. Every other type carries
    // no `agentId` upstream, so it stays `None`, which `sut` treats as
    // main-session-only.
    let owner_agent_id = match s {
        TaskState::LocalAgent(a) => Some(a.agent_id.to_string()),
        TaskState::LocalBash(bash) => bash.base.creator_agent_id.map(|id| id.to_string()),
        _ => None,
    };
    // Who stopped it, when something did — the port's witness for the oracle's
    // `stoppedByUser`. `local_agent` only; see the field's doc.
    let killed_by = match s {
        TaskState::LocalAgent(a) => a.outcome.killed_by.clone(),
        _ => None,
    };
    let (agent_type, server, tool, name, is_backgrounded, forked_skill_name) = match s {
        TaskState::LocalAgent(a) => (
            Some(a.subagent_type.clone()),
            None,
            None,
            None,
            Some(a.is_backgrounded),
            a.forked_skill_name.clone(),
        ),
        // A backgrounded shell is a task the model can address, so it carries
        // the same `is_backgrounded` flag the `Stop` hook filter reads for
        // agents (claude-code sets `isBackgrounded` on the `local_bash` record).
        TaskState::LocalBash(bash) => (None, None, None, None, bash.is_backgrounded, None),
        TaskState::MonitorMcp(m) => (None, Some(m.server_name.clone()), None, None, None, None),
        TaskState::Monitor(_) => (None, None, None, None, None, None),
        // `mcp_task` surfaces BOTH the server and the single tool it detached
        // (claude-code `Lic` `switch(n.type)`), unlike `monitor_mcp`.
        TaskState::McpTask(m) => (
            None,
            Some(m.server_name.clone()),
            Some(m.tool_name.clone()),
            None,
            None,
            None,
        ),
        TaskState::LocalWorkflow(w) => (None, None, None, Some(w.workflow_id.clone()), None, None),
        _ => (None, None, None, None, None, None),
    };
    // Terminal failure reason. `local_workflow` records the fatal script/engine
    // error on its `WorkflowTerminalOutcome`; `local_agent` stores the runner's
    // reason on the state directly (registry `set_agent_outcome`). Fusion also
    // preserves a publication/storage error independently from its computed
    // answer. Every other task type has no reason seam and stays `None`.
    let error = match s {
        TaskState::LocalWorkflow(w) => w.outcome.error.clone(),
        TaskState::LocalAgent(a) => a.error.clone(),
        TaskState::LocalFusion(f) => f.error.clone().or_else(|| f.publication_error.clone()),
        _ => None,
    };
    // F005: `local_fusion` carries its current progress-stage label (the same
    // text the Agent-tool path forwards as `subagent_activity`) so a
    // `/fusion` task's DTO/list entry can render live progress. Every other
    // task type has no such field, so this stays `None`.
    let stage = match s {
        TaskState::LocalFusion(f) => f.stage.clone(),
        _ => None,
    };
    TaskRecord {
        completed_agent_visible: false,
        notified: b.notified,
        model: match s {
            TaskState::LocalAgent(agent) => agent.outcome.model.clone(),
            _ => None,
        },
        effort: match s {
            TaskState::LocalAgent(agent) => agent.outcome.effort.clone(),
            _ => None,
        },
        is_observer: matches!(s, TaskState::LocalAgent(agent) if agent.is_observer),
        teammate_name: if matches!(s, TaskState::InProcessTeammate(_)) {
            b.creator_teammate_name.clone()
        } else {
            None
        },
        teammate_agent_id: if matches!(s, TaskState::InProcessTeammate(_)) {
            b.creator_teammate_name.as_ref().map(|name| {
                match b
                    .creator_team_name
                    .as_deref()
                    .filter(|team| !team.is_empty())
                {
                    Some(team) => format!("{name}@{team}"),
                    None => name.clone(),
                }
            })
        } else {
            None
        },
        kind: matches!(s, TaskState::Monitor(_) if b.task_type == TaskType::LocalBash)
            .then(|| "monitor".into()),
        is_parked: matches!(s, TaskState::LocalAgent(agent) if agent.is_parked),
        is_idle: matches!(s, TaskState::InProcessTeammate(teammate) if teammate.is_idle),
        awaiting_plan_approval: matches!(s, TaskState::InProcessTeammate(teammate) if teammate.awaiting_plan_approval && !b.status.is_terminal()),
        task_id: b.id.clone(),
        task_type: task_type_to_wire(b.task_type).to_string(),
        status: status_to_wire(b.status).to_string(),
        description,
        started_at_ms,
        command,
        agent_type,
        owner_agent_id,
        killed_by,
        server,
        tool,
        name,
        forked_skill_name,
        is_backgrounded,
        is_adopted: matches!(s, TaskState::LocalBash(bash) if bash.is_adopted),
        caller: match s {
            TaskState::LocalBash(bash) => bash.caller.clone(),
            _ => None,
        },
        error,
        stage,
        agent_facts: Some(agent_task_facts(s, 0)),
    }
}

/// Port of `extractTextContent(blocks, '\n')` (claude-code
/// `utils/messages.ts:2893-2901`): filter text blocks and join exact source
/// UTF-16 units with a newline. The runner's completion object is kept as a
/// projection through this consumer; no recursive `Value` is materialized.
pub(crate) fn extract_text_content(content: &Utf16JsonProjection) -> Utf16JsonProjection {
    let root = content
        .at_pointer("")
        .expect("every JSON projection has a root");
    if let Some(text) = root
        .get_property("text")
        .and_then(JsonValueView::code_units)
    {
        if !text.is_empty() {
            return root_text_projection(text);
        }
    }

    let blocks = if root.array_len().is_some() {
        Some(root)
    } else {
        root.get_property("content")
            .filter(|value| value.array_len().is_some())
    };
    let Some(blocks) = blocks else {
        return root_text_projection(&[]);
    };
    let mut joined = Vec::new();
    let mut has_text = false;
    for index in 0..blocks.array_len().unwrap_or_default() {
        let Some(block) = blocks.get_index(index) else {
            continue;
        };
        if block.get_property("type").and_then(JsonValueView::as_str) != Some("text") {
            continue;
        }
        let Some(text) = block
            .get_property("text")
            .and_then(JsonValueView::code_units)
        else {
            continue;
        };
        if has_text {
            joined.push(u16::from(b'\n'));
        }
        joined.extend_from_slice(text);
        has_text = true;
    }
    root_text_projection(&joined)
}

fn root_text_projection(units: &[u16]) -> Utf16JsonProjection {
    Utf16JsonProjection::root_string(String::from_utf16_lossy(units), units.to_vec())
        .expect("text units form a root string projection")
}

/// Recover the runner's exact completion object from a `local_agent` spool.
/// The usage footer is generated ASCII text; the JSON body is parsed directly
/// into the source projection so escaped lone surrogates remain intact.
fn agent_content_from_spool(spool: &str) -> Option<Utf16JsonProjection> {
    let trimmed = spool.trim_end();
    let body = match trimmed.rfind("\n<usage>") {
        Some(index) => &trimmed[..index],
        None => trimmed,
    }
    .trim();
    if body.is_empty() {
        return None;
    }
    Utf16JsonProjection::parse(body).ok()
}

fn task_err_to_registry_err(e: TaskError) -> TaskRegistryError {
    match e {
        TaskError::NotFound(id) => TaskRegistryError::NotFound(id),
        TaskError::UnknownType => TaskRegistryError::InvalidInput("unknown task type".into()),
        TaskError::TerminatedTask => TaskRegistryError::Internal("task already terminated".into()),
        TaskError::Unsupported => TaskRegistryError::Internal("unsupported".into()),
        TaskError::Io(s) => TaskRegistryError::Internal(format!("io: {s}")),
        TaskError::Internal(s) => TaskRegistryError::Internal(s),
    }
}

fn placeholder_input(task_type: TaskType) -> TaskSpawnInput {
    // Most spawn inputs require fields a `TaskCreate` JSON call cannot supply
    // (e.g. `LocalBash` needs `command`). The registry's `create` only
    // allocates the spool file + state slot, so the input shape is unused
    // in production for the M4-05 tool dispatch path. We pick a minimal
    // variant that matches the task_type so the create call type-checks.
    match task_type {
        TaskType::LocalBash => TaskSpawnInput::LocalBash {
            command: String::new(),
            timeout: None,
            tool_use_id: None,
        },
        TaskType::LocalAgent => TaskSpawnInput::LocalAgent {
            agent_id: lingxi_core::types::AgentId::nil(),
            subagent_type: String::new(),
            prompt: lingxi_core::types::utf16_json::Utf16JsonProjection::from(""),
            is_backgrounded: false,
            tool_use_id: None,
            creator_teammate_name: None,
            creator_team_name: None,
            creator_agent_id: None,
            spawn_request: None,
            inheritance: None,
        },
        TaskType::RemoteAgent => TaskSpawnInput::RemoteAgent {
            endpoint: String::new(),
            prompt: String::new(),
        },
        TaskType::InProcessTeammate => TaskSpawnInput::InProcessTeammate {
            spawn_request: None,
            inheritance: None,
            agent_id: lingxi_core::types::AgentId::nil(),
            name: String::new(),
            team_name: String::new(),
            description: lingxi_core::types::utf16_json::Utf16JsonProjection::from(""),
        },
        TaskType::LocalWorkflow => TaskSpawnInput::LocalWorkflow {
            session_uuid: None,
            workflow_id: String::new(),
            script: String::new(),
            resume_from_run_id: None,
            args: None,
            run_id: None,
            invocation_mode: None,
            workflow_source: None,
            script_is_verbatim_builtin: None,
            transcript_subdir: None,
            launched_from_subagent: false,
            tool_use_id: None,
            creator_teammate_name: None,
            creator_team_name: None,
            creator_agent_id: None,
            // A placeholder carries no managed-app authority: `create` only
            // allocates a spool file and a state slot, and the Host mints a
            // scope on the real `spawn` path.
        },
        TaskType::MonitorMcp => TaskSpawnInput::MonitorMcp {
            server_name: String::new(),
            watch: vec![],
        },
        TaskType::Monitor => TaskSpawnInput::Monitor {
            command: lingxi_core::types::utf16_json::Utf16JsonProjection::from(""),
            source_description: lingxi_core::types::utf16_json::Utf16JsonProjection::from(""),
            spawn_command: None,
            execution: Default::default(),
            timeout: None,
            cwd: None,
            tool_use_id: None,
            creator_teammate_name: None,
            creator_team_name: None,
            creator_agent_id: None,
        },
        TaskType::McpTask => TaskSpawnInput::McpTask {
            server_name: String::new(),
            tool_name: String::new(),
            tool_use_id: None,
            creator_teammate_name: None,
            creator_team_name: None,
            creator_agent_id: None,
        },
        TaskType::AutoModeScan => TaskSpawnInput::AutoModeScan,
        TaskType::Dream => TaskSpawnInput::Dream {
            prompt: String::new(),
            context: None,
            fork_request: None,
            fork_wire: None,
            writes: None,
            max_iterations: None,
        },
        TaskType::LocalFusion => TaskSpawnInput::LocalFusion {
            request: lingxi_core::host::FusionRequest {
                strategy: None,
                strategy_revision: None,
                strategy_snapshot: None,
                verify_claims: false,
                schema_version: lingxi_core::host::FUSION_SCHEMA_VERSION,
                origin: lingxi_core::host::FusionOrigin::Slash,
                prompt: String::new(),
                preset: lingxi_core::host::FusionPreset::Quality,
                models: None,
                dimensions: Vec::new(),
                partial_ok: true,
                max_panel: None,
                cross_provider: true,
                parent_profile: String::new(),
                parent_model: String::new(),
                mode: lingxi_core::host::FusionPanelMode::default(),
                verify_commands: Vec::new(),
            },
            conversation_id: String::new(),
        },
    }
}

#[async_trait]
impl TaskRegistryHandle for TaskRegistry {
    async fn task_output_directory(&self) -> Option<String> {
        Some(
            self.output_manager
                .output_dir()
                .to_string_lossy()
                .into_owned(),
        )
    }

    async fn create(&self, input: TaskCreateInput) -> Result<TaskRecord, TaskRegistryError> {
        let task_type = task_type_from_wire(&input.task_type)?;
        let id = self
            .create(
                task_type,
                placeholder_input(task_type),
                input.description.clone(),
            )
            .await
            .map_err(task_err_to_registry_err)?;
        Ok(TaskRecord {
            task_id: id,
            task_type: input.task_type,
            status: "pending".into(),
            description: input.description.clone(),
            // `create` allocates a placeholder spawn input with an empty command
            // (`placeholder_input`), so no real command is available at this point;
            // a `local_bash` record gets its command once `state_to_record` reads
            // the populated bash state. `None` here matches the pre-spawn shape.
            command: None,
            // The per-type hook-payload extras are likewise unpopulated at the
            // placeholder-create point; they fill in once `state_to_record` reads
            // a real spawned state.
            agent_facts: None,
            ..Default::default()
        })
    }

    async fn resolve_stop_target(
        &self,
        requested: &str,
        named_agents: &[(String, String)],
    ) -> Result<lingxi_core::host::task_registry::TaskStopResolution, TaskRegistryError> {
        let records = <Self as TaskRegistryHandle>::list(self, TaskListFilter::default()).await?;
        // The `Agent` tool publishes the AGENT uuid to the model and instructs it
        // to use that id (`tools/agent/src/agent.rs:822`); an async agent's task
        // is registered under both uuid spellings as aliases
        // (`registry.rs:5356-5357`). `TaskOutput` resolves them because
        // `registry.get` runs `canonical_or_raw`, but
        // `crate::resolve::resolve_stop_target` matches only `task_id`,
        // `teammate_agent_id` and named agents — so the SAME id the model was
        // told to use worked for TaskOutput and failed for TaskStop.
        //
        // Try the alias map first; a real task id still wins, because
        // `resolve_task_id` checks the task map before the alias map.
        if let Some(task_id) = self.resolve_task_id(requested).await {
            if let Some(record) = records.iter().find(|r| r.task_id == task_id) {
                return Ok(lingxi_core::host::task_registry::TaskStopResolution::Found(
                    record.clone(),
                ));
            }
        }
        let mut canonical_names = Vec::new();
        for (name, id) in named_agents {
            if let Some(state) = self.get(id).await {
                canonical_names.push((name.clone(), state.base().id.clone()));
            }
        }
        Ok(crate::resolve::resolve_stop_target(
            requested,
            records,
            &canonical_names,
        ))
    }

    async fn get(&self, id: &str) -> Result<Option<TaskRecord>, TaskRegistryError> {
        Ok(self.get(id).await.as_ref().map(state_to_record))
    }

    async fn list(&self, filter: TaskListFilter) -> Result<Vec<TaskRecord>, TaskRegistryError> {
        let want_status = match filter.status.as_deref() {
            Some(s) => Some(status_from_wire(s)?),
            None => None,
        };
        let mut out = Vec::new();
        for (source_order, state) in self.list().await.into_iter().enumerate() {
            if !self.workflow_visible_in_current_session(&state) {
                continue;
            }
            if let Some(want) = want_status {
                if state.base().status != want {
                    continue;
                }
            }
            let mut record = state_to_record(&state);
            if let Some(facts) = record.agent_facts.as_mut() {
                facts.source_order = source_order;
            }
            record.completed_agent_visible = self.completed_agent_visible(&record.task_id).await;
            out.push(record);
        }
        Ok(out)
    }

    async fn update(
        &self,
        id: &str,
        patch: TaskUpdatePatch,
    ) -> Result<TaskRecord, TaskRegistryError> {
        if let Some(ref s) = patch.status {
            return <Self as TaskRegistryHandle>::set_status(self, id, s).await;
        }
        // No-op patch — just return current state.
        match self.get(id).await {
            Some(state) => Ok(state_to_record(&state)),
            None => Err(TaskRegistryError::NotFound(id.into())),
        }
    }

    async fn set_status(&self, id: &str, status: &str) -> Result<TaskRecord, TaskRegistryError> {
        let s = status_from_wire(status)?;
        let state = self
            .set_status(id, s)
            .await
            .map_err(task_err_to_registry_err)?;
        Ok(state_to_record(&state))
    }

    async fn set_exit_code(&self, id: &str, exit_code: i32) -> Result<(), TaskRegistryError> {
        // Shell-backed worker exit-code write-through — see
        // `TaskRegistry::set_bash_exit_code`.
        self.set_bash_exit_code(id, exit_code)
            .await
            .map_err(task_err_to_registry_err)
    }

    async fn kill(&self, id: &str) -> Result<TaskRecord, TaskRegistryError> {
        self.kill(id).await.map_err(task_err_to_registry_err)?;
        // After kill, fetch the (now-killed) state for the record.
        match self.get(id).await {
            Some(state) => Ok(state_to_record(&state)),
            None => Err(TaskRegistryError::NotFound(id.into())),
        }
    }

    async fn kill_with_reason(
        &self,
        id: &str,
        killed_by: &str,
    ) -> Result<TaskRecord, TaskRegistryError> {
        TaskRegistry::kill_with_reason(self, id, killed_by)
            .await
            .map_err(task_err_to_registry_err)?;
        match self.get(id).await {
            Some(state) => Ok(state_to_record(&state)),
            None => Err(TaskRegistryError::NotFound(id.into())),
        }
    }

    async fn spawn_websocket_monitor(
        &self,
        registration: lingxi_core::host::task_registry::WebSocketMonitorRegistration,
        http: std::sync::Arc<dyn lingxi_core::host::HttpTransport>,
    ) -> Result<String, TaskRegistryError> {
        let source_description = registration.task.description.clone();
        let row_description = source_description.clone();
        TaskRegistry::spawn(
            self,
            TaskType::Monitor,
            TaskSpawnInput::MonitorWs(crate::task_trait::WebSocketMonitorInput {
                registration,
                http,
            }),
            row_description,
        )
        .await
        .map_err(task_err_to_registry_err)
    }

    async fn spawn_monitor(&self, reg: MonitorRegistration) -> Result<String, TaskRegistryError> {
        let source_description = reg.description;
        let row_description = source_description.clone();
        let timeout = if reg.persistent || reg.timeout_ms == 0 {
            None
        } else {
            Some(std::time::Duration::from_millis(reg.timeout_ms))
        };
        TaskRegistry::spawn(
            self,
            TaskType::Monitor,
            TaskSpawnInput::Monitor {
                command: reg.command,
                source_description,
                spawn_command: reg.spawn_command,
                execution: reg.execution,
                timeout,
                cwd: reg.cwd.map(PathBuf::from),
                tool_use_id: reg.tool_use_id,
                creator_teammate_name: reg.creator_teammate_name,
                creator_team_name: reg.creator_team_name,
                creator_agent_id: reg.creator_agent_id,
            },
            row_description,
        )
        .await
        .map_err(task_err_to_registry_err)
    }

    async fn notify_monitor_event(
        &self,
        id: &str,
        event: lingxi_core::types::utf16_json::Utf16JsonProjection,
        housekeeping: bool,
    ) {
        let _ = TaskRegistry::enqueue_monitor_event(self, id, event, housekeeping).await;
    }

    async fn output_status(&self, id: &str) -> Result<Option<String>, TaskRegistryError> {
        self.output_completion_status(id)
            .await
            .map(|status| Some(status_to_wire(status).to_owned()))
            .map_err(task_err_to_registry_err)
    }

    async fn output(
        &self,
        id: &str,
        offset: Option<u64>,
    ) -> Result<TaskOutputChunk, TaskRegistryError> {
        let state = self
            .get(id)
            .await
            .ok_or_else(|| TaskRegistryError::NotFound(id.into()))?;
        let status = state.base().status;
        // Mirror TS `bashTask.result?.code ?? null`: only local-bash tasks carry
        // a process exit code; other task types report `None`.
        let exit_code = match &state {
            TaskState::LocalBash(s) => s.exit_code,
            TaskState::Monitor(s) => s.exit_code,
            _ => None,
        };
        // Mirror the TS poll predicate `status !== 'running' && status !==
        // 'pending'`. A paused workflow is complete for output retrieval even
        // though it is intentionally non-terminal in the task lifecycle.
        let done = !matches!(status, TaskStatus::Pending | TaskStatus::Running);
        let output_file = state.base().output_file.clone();
        let opts = crate::output_manager::OutputOptions {
            offset,
            limit: None,
        };
        let out = self
            .output_manager
            .read(&output_file, opts)
            .await
            .map_err(|e| match e {
                crate::output_manager::OutputError::Io(s) => {
                    TaskRegistryError::Internal(format!("io: {s}"))
                }
                crate::output_manager::OutputError::PathEscape(p) => {
                    TaskRegistryError::Internal(format!("path escape: {p}"))
                }
                // Unreachable on the read path (exclusive-create only fires in
                // `allocate`), but the match must stay exhaustive.
                crate::output_manager::OutputError::AlreadyExists(p) => {
                    TaskRegistryError::Internal(format!("spool already allocated: {p}"))
                }
                crate::output_manager::OutputError::SwapRefused(reason) => {
                    TaskRegistryError::Internal(reason)
                }
            })?;
        // Agent-specific fields (TS `getTaskOutputData` `local_agent` branch,
        // `TaskOutputTool.tsx:91-106`): carry the agent's `error` + `prompt`
        // through, and extract the CLEAN final answer from the spooled
        // transcript so the model sees the answer (not the raw JSON blob).
        // `error`/`prompt`/`result` stay `None` for non-agent task types
        // (matching the TS shape, where only `local_agent` adds these keys).
        let (error, prompt, result) = match &state {
            TaskState::LocalAgent(a) => {
                let clean = a
                    .outcome
                    .result
                    .clone()
                    .filter(|value| {
                        value
                            .string_units("")
                            .is_some_and(|units| !units.is_empty())
                    })
                    .or_else(|| {
                        agent_content_from_spool(&out.content)
                            .map(|content| extract_text_content(&content))
                            .filter(|value| {
                                value
                                    .string_units("")
                                    .is_some_and(|units| !units.is_empty())
                            })
                    });
                (a.error.clone(), Some(a.prompt.clone()), clean)
            }
            _ => (None, None, None),
        };
        let output_path = out
            .physical_spool_authoritative
            .then(|| output_file.to_str().map(str::to_string))
            .flatten();
        // TO-06: an `mcp_task`'s model-facing output is a SYNTHETIC metadata
        // block, not the spool (claude-code `getTaskOutputData`'s `mcp_task`
        // branch). The registry owns the two timestamps the block's `elapsed:`
        // line needs, so the elapsed value is computed here rather than at the
        // tool, which has neither.
        let mcp = match &state {
            TaskState::McpTask(mcp) => {
                let end = mcp.base.end_time.unwrap_or_else(std::time::SystemTime::now);
                let elapsed_ms = end
                    .duration_since(mcp.base.start_time)
                    .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
                    // `Math.max(0, …)`: a clock that went backwards reads as 0.
                    .unwrap_or(0);
                Some(lingxi_core::host::task_registry::McpTaskOutputMeta {
                    server_name: mcp.server_name.clone(),
                    tool_name: mcp.tool_name.clone(),
                    mcp_status: mcp.mcp_status.clone(),
                    status_message: mcp.status_message.clone(),
                    elapsed_ms,
                })
            }
            _ => None,
        };
        let harness_head = match &state {
            TaskState::LocalAgent(agent) if status != TaskStatus::Killed => {
                agent.outcome.max_turns_reached.map(|limit| {
                    lingxi_core::host::subagent_output::max_turns_harness_note(
                        limit,
                        &agent.subagent_type,
                        result.as_ref().is_some_and(|text| {
                            text.string_units("").is_some_and(|units| !units.is_empty())
                        }),
                    )
                })
            }
            _ => None,
        };
        // Recheck after the filesystem await. Export fences a running shell
        // under the task-row lock; a completion that arrived during this read
        // must stay waiting until transfer commits or rolls back. A terminal
        // row cannot become newly exportable after this check.
        let effective = self
            .output_completion_status(id)
            .await
            .map_err(task_err_to_registry_err)?;
        let waiting_for_transfer =
            matches!(&state, TaskState::LocalBash(_)) && effective == TaskStatus::Running;
        let status = if waiting_for_transfer {
            TaskStatus::Running
        } else {
            status
        };
        let done = done && !waiting_for_transfer;
        let exit_code = if waiting_for_transfer {
            None
        } else {
            exit_code
        };
        Ok(TaskOutputChunk {
            harness_head,
            task_id: state.base().id.clone(),
            content: out.content,
            total_lines: out.total_lines,
            truncated: out.truncated,
            status: Some(status_to_wire(status).to_string()),
            exit_code,
            done,
            error,
            prompt,
            result,
            // Surface the absolute spool path only while its bytes agree with
            // the authoritative projection. A terminal in-memory override can
            // remain authoritative after a best-effort disk rewrite fails.
            output_path,
            mcp,
        })
    }

    async fn allocate_bash_output(
        &self,
    ) -> Result<lingxi_core::host::task_registry::BackgroundBashHandle, TaskRegistryError> {
        let (task_id, path) = TaskRegistry::allocate_bash_output(self)
            .await
            .map_err(task_err_to_registry_err)?;
        let output_path = path.to_str().map(str::to_string).ok_or_else(|| {
            TaskRegistryError::Internal("task output path is not valid UTF-8".into())
        })?;
        Ok(lingxi_core::host::task_registry::BackgroundBashHandle {
            task_id,
            output_path,
        })
    }

    async fn register_background_bash(
        &self,
        task_id: &str,
        registration: lingxi_core::host::task_registry::BackgroundBashRegistration,
    ) -> Result<(), TaskRegistryError> {
        TaskRegistry::register_background_bash(
            self,
            task_id.to_string(),
            registration.command,
            registration.description,
            registration.tool_use_id,
            registration.cwd,
            registration.creator_agent_id,
        )
        .await
        .map(|_| ())
        .map_err(task_err_to_registry_err)
    }

    async fn discard_bash_output(&self, task_id: &str) {
        TaskRegistry::discard_bash_output(self, task_id).await;
    }

    async fn bind_background_killer(
        &self,
        id: &str,
        killer: std::sync::Arc<dyn lingxi_core::host::task_registry::TaskKiller>,
    ) -> Result<(), TaskRegistryError> {
        TaskRegistry::bind_background_killer(self, id, killer)
            .await
            .map_err(task_err_to_registry_err)
    }

    async fn bind_background_process(
        &self,
        id: &str,
        pid: u32,
        killer: std::sync::Arc<dyn lingxi_core::host::task_registry::TaskKiller>,
    ) -> Result<(), TaskRegistryError> {
        TaskRegistry::bind_background_bash_process(self, id, Some(pid), killer)
            .await
            .map_err(task_err_to_registry_err)
    }

    async fn kill_background_shells_for_agent(
        &self,
        agent_id: lingxi_core::types::AgentId,
    ) -> usize {
        TaskRegistry::kill_background_shells_for_agent(self, agent_id).await
    }

    async fn register_foreground_bash(
        &self,
        task_id: &str,
        registration: lingxi_core::host::task_registry::BackgroundBashRegistration,
        auto_background_armed: bool,
    ) -> Result<(), TaskRegistryError> {
        TaskRegistry::register_foreground_bash(self, task_id, registration, auto_background_armed)
            .await
            .map_err(task_err_to_registry_err)
    }

    async fn unregister_foreground_bash(&self, task_id: &str) {
        TaskRegistry::unregister_foreground_bash(self, task_id).await;
    }

    async fn bind_background_requester(
        &self,
        task_id: &str,
        requester: std::sync::Arc<dyn lingxi_core::host::task_registry::TaskBackgrounder>,
    ) -> Result<(), TaskRegistryError> {
        TaskRegistry::bind_background_requester(self, task_id, requester)
            .await
            .map_err(task_err_to_registry_err)
    }

    async fn background_task(&self, task_id: &str) -> bool {
        TaskRegistry::background_task(self, task_id).await
    }

    async fn not_found_rosters(
        &self,
        caller_agent_id: Option<&str>,
        named_agent_ids: &[String],
    ) -> lingxi_core::host::task_registry::TaskNotFoundRosters {
        TaskRegistry::not_found_rosters(self, caller_agent_id, named_agent_ids).await
    }

    async fn background_task_for_tool_use(&self, tool_use_id: &str) -> bool {
        TaskRegistry::background_task_for_tool_use(self, tool_use_id).await
    }

    async fn append_bash_output(
        &self,
        task_id: &str,
        content: &str,
    ) -> Result<(), TaskRegistryError> {
        let path = self
            .output_manager
            .path_for(task_id)
            .map_err(|error| TaskRegistryError::Internal(error.to_string()))?;
        self.output_manager
            .append(&path, content)
            .await
            .map_err(|error| TaskRegistryError::Internal(error.to_string()))
    }

    async fn finalize_persisted_output(
        &self,
        id: &str,
        max_bytes: u64,
    ) -> Result<Option<u64>, TaskRegistryError> {
        let path = self
            .output_manager
            .path_for(id)
            .map_err(|error| TaskRegistryError::Internal(error.to_string()))?;
        self.output_manager
            .finalize_persisted_output(&path, max_bytes)
            .await
            .map(Some)
            .map_err(|error| TaskRegistryError::Internal(error.to_string()))
    }

    async fn flush_bash_output(&self, task_id: &str) -> Result<(), TaskRegistryError> {
        let path = self
            .output_manager
            .path_for(task_id)
            .map_err(|error| TaskRegistryError::Internal(error.to_string()))?;
        self.output_manager
            .flush_writer(&path)
            .await
            .map_err(|error| TaskRegistryError::Internal(error.to_string()))
    }

    async fn notify_bash_stall(&self, task_id: &str, tail: &str) {
        TaskRegistry::notify_bash_stall(self, task_id, tail).await;
    }

    async fn claim_bash_memory_pressure_stop(&self, task_id: &str) -> bool {
        TaskRegistry::claim_bash_memory_pressure_stop(self, task_id).await
    }

    async fn mark_shell_supervised(&self, id: &str) {
        TaskRegistry::mark_shell_supervised(self, id).await;
    }

    async fn settle_background_bash_deadline(
        &self,
        id: &str,
        exit_code: Option<i32>,
    ) -> Result<(), TaskRegistryError> {
        TaskRegistry::settle_background_bash_deadline(self, id, exit_code)
            .await
            .map_err(task_err_to_registry_err)
    }

    async fn settle_background_bash(
        &self,
        id: &str,
        exit_code: Option<i32>,
        killed: bool,
    ) -> Result<(), TaskRegistryError> {
        TaskRegistry::settle_background_bash(self, id, exit_code, killed)
            .await
            .map_err(task_err_to_registry_err)
    }

    async fn mark_notified(&self, id: &str) -> Result<(), TaskRegistryError> {
        // Dispatch to the inherent `TaskRegistry::mark_notified`, which sets the
        // `notified` flag while keeping the task addressable.
        TaskRegistry::mark_notified(self, id)
            .await
            .map_err(task_err_to_registry_err)
    }

    fn subscribe_task_notifications(&self) -> Option<tokio::sync::watch::Receiver<u64>> {
        Some(TaskRegistry::subscribe_task_notifications(self))
    }

    async fn has_pending_task_notifications_for(
        &self,
        recipient: Option<lingxi_core::types::AgentId>,
    ) -> bool {
        TaskRegistry::has_pending_task_notifications_for(self, recipient).await
    }

    async fn take_pending_task_notifications_for(
        &self,
        recipient: Option<lingxi_core::types::AgentId>,
        task_delivery_policy: lingxi_core::host::task_delivery::TaskDeliveryPolicy,
    ) -> Result<Vec<lingxi_core::host::task_registry::TaskNotification>, TaskRegistryError> {
        Ok(
            TaskRegistry::take_pending_task_notifications_for(
                self,
                recipient,
                task_delivery_policy,
            )
            .await,
        )
    }

    fn web_search_calls(&self) -> u32 {
        // Delegate to the inherent atomic-load method (`getWebSearchCalls(){return
        // n}`). Explicit `TaskRegistry::` path selects the inherent method over the
        // trait default, so the `WebSearch` tool observes the real session counter
        // through the seam rather than the null-registry `0` stub.
        TaskRegistry::web_search_calls(self)
    }

    fn increment_web_search_calls(&self) {
        // `incrementWebSearchCalls(){n++}` — the inherent atomic fetch-add.
        TaskRegistry::increment_web_search_calls(self);
    }

    fn try_reserve_web_search_call(&self, max: u32) -> Result<(), u32> {
        TaskRegistry::try_reserve_web_search_call(self, max)
    }

    fn reset_web_search_calls(&self) {
        // `resetWebSearchCalls(){n=0}` — the inherent atomic store.
        TaskRegistry::reset_web_search_calls(self);
    }
}
