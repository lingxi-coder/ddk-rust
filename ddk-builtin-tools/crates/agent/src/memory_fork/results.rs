// Reduced from LingXi `harness-runtime/crates/agent/src/memory_fork/results.rs`: only what the tools here use.
//! Per-worker model projections. Every invocation still runs through the
//! memory permission gate and reads current data before we compare results.
use crate::handback_output::{HandbackReportOutput, PREVIEW_UTF16};
use lingxi_core::host::tool_invoker::{ToolInvocationResult, ToolInvokerError};
use lingxi_core::types::utf16_json::Utf16JsonProjection as Source;
use std::collections::{HashMap, HashSet};
use std::hash::{DefaultHasher, Hash, Hasher};
use std::sync::Mutex;

const SHELL_LIMIT: usize = 30_000;
const REPEAT_NOTICE: usize = 6;
const REPEAT_STOP: usize = 12;
const CONSOLIDATION_REMINDER: &str = "<system-reminder>\nYou are repeating inspections without finding new information. Inspection is complete. Proceed directly to consolidation and pruning using the contents already returned. Do not call Read, Glob, Grep or shell inspections again for these results. Your next action should be a supported Write or Edit, removal of a confirmed redundant memory file, or a final answer if no changes are needed. Keep the current facts in one canonical note and reconcile MEMORY.md with the files you keep.\n</system-reminder>";

/// State belongs to one fork, never the parent or another worker.
pub struct MemoryToolResults {
    output: Option<HandbackReportOutput>,
    auto_dream: Option<Mutex<ReadProgress>>,
}

#[derive(Default)]
struct ReadProgress {
    // Keep only the last digest for a call. A file reverting from B to A is
    // a change even if A appeared earlier in this fork.
    last: HashMap<u64, u64>,
    search_hits: HashSet<u64>,
    last_was_search: bool,
    used_read_grace: bool,
    reminder_sent: bool,
    review_pending: bool,
    shell_denials: usize,
    denial_notice: bool,
    consecutive: usize,
}

impl ReadProgress {
    fn observe(&mut self, name: &str, input: &Source, units: &[u16]) -> usize {
        let mut hash = DefaultHasher::new();
        name.hash(&mut hash);
        input
            .to_json_string()
            .expect("valid tool input")
            .hash(&mut hash);
        let key = hash.finish();
        let mut content = DefaultHasher::new();
        units.hash(&mut content);
        let digest = content.finish();
        let previous = self.last.insert(key, digest);
        let search = matches!(name, "Glob" | "Grep");
        // A series of narrower patterns can enumerate an already returned
        // directory one file at a time. Track the actual paths or matching
        // lines, including their root. A changed response to a known query
        // still wins, even if the change was the removal of a line.
        let mut covered = false;
        if search && input.string_at("").is_none() && !units.is_empty() {
            covered = true;
            for line in units
                .split(|unit| *unit == 10)
                .filter(|line| !line.is_empty())
            {
                let mut entry = DefaultHasher::new();
                (name, input.string_at("/path"), line).hash(&mut entry);
                if self.search_hits.insert(entry.finish()) {
                    covered = false;
                }
            }
        }
        if previous.map_or(covered, |prior| prior == digest) {
            // Allow one verification pass when the worker switches from a
            // stalled search to opening the notes before editing them.
            if self.consecutive >= REPEAT_NOTICE
                && self.last_was_search
                && name == "Read"
                && !self.used_read_grace
            {
                self.consecutive = 0;
                self.used_read_grace = true;
            }
            self.consecutive += 1;
        } else {
            self.consecutive = 0;
            self.used_read_grace = false;
        }
        self.last_was_search = search;
        self.consecutive
    }
}

impl MemoryToolResults {
    pub(crate) fn new(output: Option<HandbackReportOutput>, auto_dream: bool) -> Self {
        Self {
            output,
            auto_dream: auto_dream.then(Mutex::default),
        }
    }

    pub(crate) async fn project(
        &self,
        name: &str,
        input: &Source,
        provider_id: Option<&str>,
        mut result: ToolInvocationResult,
    ) -> Result<ToolInvocationResult, ToolInvokerError> {
        let shell = matches!(name, "Bash" | "PowerShell" | "Shell");
        if let Some(progress) = self.auto_dream.as_ref().filter(|_| !result.is_error) {
            let mut state = progress.lock().unwrap_or_else(|e| e.into_inner());
            state.shell_denials = 0;
            state.denial_notice = false;
        }
        if !shell && !matches!(name, "Read" | "Grep" | "Glob") {
            if let Some(progress) = self.auto_dream.as_ref().filter(|_| !result.is_error) {
                *progress.lock().unwrap_or_else(|e| e.into_inner()) = ReadProgress::default();
            }
            return Ok(result);
        }
        // Rooted memory pruning is performed by the host before Bash.call.
        // Handle empty successful output here so both paths agree.
        if name == "Bash"
            && !result.is_error
            && result
                .model_content
                .as_ref()
                .and_then(|text| text.string_at(""))
                == Some("")
        {
            result.model_content = Some("(Bash completed with no output)".into());
        }
        let body = result.model_content.as_ref().unwrap_or(&result.data);
        let Some(units) = body.string_units("") else {
            return Ok(result);
        };
        if let Some(progress) = self.auto_dream.as_ref().filter(|_| !result.is_error) {
            // A pattern change alone is not progress when the same lines are
            // omitted or the same directory keeps yielding empty searches.
            // Keep exact queries to detect changes to earlier results.
            let empty_search = matches!(
                (name, body.string_at("")),
                ("Grep", Some("No matches found")) | ("Glob", Some("No files found"))
            );
            let target = if empty_search {
                Some(Source::from(
                    input.string_at("/path").unwrap_or_default().to_owned(),
                ))
            } else {
                omitted_transcript_target(name, input, body)
            };
            let mut state = progress.lock().unwrap_or_else(|e| e.into_inner());
            let repeats = state.observe(name, target.as_ref().unwrap_or(input), &units);
            if repeats >= REPEAT_STOP {
                return Err(ToolInvokerError::Abort(
                    "Dream stopped after repeated unchanged tool results without progress.".into(),
                ));
            }
            // A batch can contain several repeated Reads. Recheck outstanding
            // file work once more when we start returning the limit notice.
            if repeats == REPEAT_STOP - 3 {
                state.review_pending = true;
            }
            // A result is untrusted tool data. Send the host's guidance as
            // its own meta row once per inspection phase, before a long
            // sequence of duplicate calls can dominate the conversation.
            let duplicate_preview = repeats > 0 && units.len() > PREVIEW_UTF16;
            let omitted_again = repeats > 0 && !empty_search && target.is_some();
            // Tool definitions precede the system prompt in the cache key.
            // Keep them frozen even on a stall. Only append advice to the tail.
            if repeats == REPEAT_NOTICE
                || (!state.reminder_sent
                    && state.last.len() >= REPEAT_NOTICE
                    && (duplicate_preview || omitted_again))
            {
                state.reminder_sent = true;
                state.review_pending = true;
                result
                    .new_messages
                    .push(lingxi_core::types::ConversationMessage::user_meta(
                        lingxi_core::types::MessageId::new(),
                        CONSOLIDATION_REMINDER.into(),
                    ));
            }
            if empty_search && repeats >= REPEAT_NOTICE {
                result.model_content = Some(format!(
                    "{}\nSeveral searches here have returned no results. Use the evidence already gathered to finish consolidating the notes and their MEMORY.md links, then stop.",
                    body.string_at("").unwrap_or_default()
                ).into());
                return Ok(result);
            }
            if omitted_again {
                result.model_content = Some(format!(
                    "{}\nThese same lines were omitted before. Changing the search pattern cannot reveal them. If still needed, use Read with offset and limit for the specific lines. Otherwise finish consolidating the notes and their MEMORY.md links.",
                    body.string_at("").unwrap_or_default()
                ).into());
                return Ok(result);
            }
            // A duplicate larger than a preview can already cost thousands
            // of tokens. Small verification reads retain the native reply.
            if repeats >= REPEAT_NOTICE || duplicate_preview {
                let notice = if repeats >= REPEAT_STOP - 3 {
                    "Inspection limit reached. The worker will stop if unchanged calls continue. Make the justified memory changes now or finish without further tools."
                } else if matches!(name, "Grep" | "Glob") {
                    "These entries have already been returned. Use the earlier results. Finish consolidating the notes and their MEMORY.md links, then stop."
                } else {
                    "This result is unchanged. Use the earlier tool result. Finish consolidating the notes and their MEMORY.md links, then stop."
                };
                result.model_content = Some(notice.into());
                return Ok(result);
            }
            if name == "Read"
                && input.string_at("/file_path").is_some_and(|p| {
                    p.ends_with(".jsonl")
                        && self.output.as_ref().is_some_and(|out| {
                            std::path::Path::new(p).parent() == out.session_dir.parent()
                        })
                })
            {
                if let Some(text) = body.string_at("").and_then(without_prompt_snapshots) {
                    result.model_content = Some(text.into());
                    return Ok(result);
                }
            }
        }
        if shell && units.len() > SHELL_LIMIT {
            if let Some(output) = &self.output {
                if let Some(saved) = output
                    .substitute_above(&units, provider_id, SHELL_LIMIT)
                    .await
                {
                    result.model_content = Some(saved.text);
                }
            }
        }
        Ok(result)
    }
}

fn omitted_transcript_target(name: &str, input: &Source, body: &Source) -> Option<Source> {
    let path = input.string_at("/path")?;
    if name != "Grep" || !path.ends_with(".jsonl") {
        return None;
    }
    let text = body.string_at("")?;
    (!text.is_empty()
        && text.lines().all(|line| {
            line.strip_suffix(":[Omitted long matching line]")
                .is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
        }))
    .then(|| Source::from(path.to_owned()))
}

/// LingXi transcripts may contain a complete copy of the host prompt in one
/// numbered line. It is not dialogue. Keep line numbers and every other row.
fn without_prompt_snapshots(text: &str) -> Option<String> {
    if text.len() <= SHELL_LIMIT || !text.contains("prompt_snapshot") {
        return None;
    }
    let mut shortened = String::new();
    let mut changed = false;
    for line in text.split_inclusive('\n') {
        if line.len() > SHELL_LIMIT {
            if let Some((number, json)) = line.split_once('\t') {
                if let Ok(row) = serde_json::from_str::<serde_json::Value>(json) {
                    if row["type"] == "attachment" && row["attachment"]["type"] == "prompt_snapshot"
                    {
                        shortened.push_str(number);
                        shortened.push_str("\t[Omitted host prompt snapshot]");
                        if line.ends_with('\n') {
                            shortened.push('\n');
                        }
                        changed = true;
                        continue;
                    }
                }
            }
        }
        shortened.push_str(line);
    }
    changed.then_some(shortened)
}
