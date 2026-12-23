//! What an agent knows from its earlier calls, for tools that have forgotten it: the process was
//! started again, or nobody came back for a long time.

use std::collections::HashMap;
use std::path::{Path, PathBuf};

use ddk_core::{InvocationContext, KEY_PREFIX_CONVERSATION, Part, ToolContext, validate_state_key};
use serde_json::{Value, json};
use tool_api::read_file_state::{ReadFileEntry, ReadFileStateMap, new_read_file_state_map};
use tool_file::file_meta::normalize_to_lf_units;

use crate::restore;

/// Tools whose calls name a file the agent has seen or written.
const FILE_TOOLS: [&str; 4] = ["Read", "Write", "Edit", "NotebookEdit"];

/// An agent in one of its conversations.
pub(crate) struct Who<'a> {
    pub(crate) agent: &'a str,
    /// The name of the conversation, when that is not the session's own.
    pub(crate) conversation: Option<&'a str>,
    pub(crate) branch: &'a str,
    pub(crate) session: Option<&'a dyn ddk_core::Session>,
    /// Whether the conversation is over with its run.
    pub(crate) passes: bool,
    pub(crate) makes_a_call: bool,
}

impl<'a> Who<'a> {
    pub(crate) fn calls(ctx: &'a dyn ToolContext) -> Self {
        let conversation = ctx.conversation_id();
        Self {
            agent: ctx.agent_name(),
            conversation,
            branch: ctx.branch(),
            session: ctx.session(),
            passes: conversation.is_some() && conversation == ctx.orchestration_edge_id(),
            makes_a_call: true,
        }
    }

    pub(crate) fn runs(ctx: &'a dyn InvocationContext) -> Self {
        let conversation = ctx.conversation_id();
        Self {
            agent: ctx.agent_name(),
            conversation,
            branch: ctx.branch(),
            session: Some(ctx.session()),
            passes: conversation.is_some() && conversation == ctx.orchestration_edge_id(),
            makes_a_call: false,
        }
    }

    /// What tells its tools from those of others in the session.
    pub(crate) fn key(&self) -> (String, Option<String>) {
        (self.agent.to_owned(), self.conversation.map(str::to_owned))
    }
}

/// Where the state of a session has the folder of an agent's shell.
fn key(agent: &str) -> Option<String> {
    let key = format!("{KEY_PREFIX_CONVERSATION}builtin_tools:folder:{agent}");
    validate_state_key(&key).is_ok().then_some(key)
}

/// Keeps `folder`, where the agent's shell is, in the session's state.
pub(crate) fn note_folder(ctx: &dyn ToolContext, folder: &Path) {
    let Some(key) = key(ctx.agent_name()) else { return };
    let mut actions = ctx.actions();
    actions.state_delta.insert(key, json!(folder));
    ctx.set_actions(actions);
}

/// The folder the agent's shell was in, as the session's state has it.
pub(crate) fn folder(who: &Who<'_>) -> Option<PathBuf> {
    who.session?.state().get(&key(who.agent)?)?.as_str().map(PathBuf::from)
}

/// The files that the calls in the agent's history have shown or written as a whole, and those
/// it was shown again after a summary.
///
/// This is what LingXi does with the history of a session it resumes. When a file was changed is
/// not known, so a tool that writes one compares the text, and refuses when it is another.
pub(crate) fn files(who: &Who<'_>, root: &Path) -> ReadFileStateMap {
    let known = new_read_file_state_map();
    let Some(session) = who.session else { return known };
    let mut files = known.lock().expect("nobody else has it yet");
    let mut note = |name: &str, args: &Value, result: Option<&str>| {
        let path = args["file_path"].as_str().or(args["notebook_path"].as_str());
        let Some(path) = path.filter(|path| Path::new(path).is_absolute()) else { return };
        let path = tool_file::normalize_model_file_path(path, root);
        let before = files.peek(&path).map(|entry| entry.content);
        match result.and_then(|result| after(name, args, result, before)) {
            Some(content) => {
                let entry = ReadFileEntry {
                    content,
                    mtime_ms: i64::MIN,
                    offset: None,
                    limit: None,
                    from_read: name == "Read",
                    seeded_from_context: false,
                    is_partial_view: false,
                };
                files.set_with_requested_aliases(path, entry, true, Vec::new());
            }
            // What was known before may be out of date.
            None => drop(files.remove(&path)),
        }
    };
    let mut calls = HashMap::new();
    for content in session.conversation_history_with_context(who.agent, who.branch) {
        if let Some((args, result)) = restore::as_read(&content) {
            note("Read", &args, Some(result));
            continue;
        }
        for part in content.parts {
            let succeeded = part.tool_result_status().is_none();
            match part {
                Part::FunctionCall { name, args, id: Some(id), .. }
                    if FILE_TOOLS.contains(&name.as_str()) =>
                {
                    calls.insert(id, (name, args));
                }
                Part::FunctionResponse { function_response: result, id: Some(id), .. } => {
                    if let Some((name, args)) = calls.remove(&id).filter(|_| succeeded) {
                        let text = result.response.as_str();
                        note(&name, &args, text.filter(|_| result.inline_data.is_empty()));
                    }
                }
                _ => {}
            }
        }
    }
    drop(files);
    known
}

/// The text of the file after a call that worked, when the call and its `result` say all of it.
fn after(name: &str, args: &Value, result: &str, before: Option<String>) -> Option<String> {
    let text = |name: &str| args[name].as_str();
    let asks = |name: &str| args.get(name).is_some_and(|value| !value.is_null());
    match name {
        "Read" if asks("offset") || asks("limit") => None,
        "Read" if result == tool_file::read::EMPTY_FILE_WARNING => Some(String::new()),
        "Read" => without_numbers(result),
        "Write" => {
            let written = text("content")?;
            let written = written.strip_prefix('\u{feff}').unwrap_or(written);
            let units: Vec<_> = written.encode_utf16().collect();
            String::from_utf16(&normalize_to_lf_units(&units)).ok()
        }
        "Edit" => {
            let (old, new) = (text("old_string")?, text("new_string")?);
            let before = before?;
            let all = args["replace_all"] == true || text("replace_all") == Some("true");
            let changed = before.replacen(old, new, if all { usize::MAX } else { 1 });
            before.contains(old).then_some(changed)
        }
        _ => None,
    }
}

/// The lines of `result`, which `Read` has numbered from the first one on.
fn without_numbers(result: &str) -> Option<String> {
    let lines = result.split('\n').zip(1_u64..);
    let lines = lines.map(|(line, number)| line.strip_prefix(&format!("{number}\t")));
    lines.collect::<Option<Vec<_>>>().map(|lines| lines.join("\n"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_call_says_what_is_in_the_file_only_when_it_says_all_of_it() {
        let read = |args: Value, result: &str| after("Read", &args, result, None);
        assert_eq!(read(json!({}), "1\ta\n2\t"), Some("a\n".into()));
        assert_eq!(read(json!({"offset": null}), "1\ta"), Some("a".into()));
        assert_eq!(read(json!({}), tool_file::read::EMPTY_FILE_WARNING), Some(String::new()));
        assert_eq!(read(json!({"limit": 1}), "1\ta"), None);
        assert_eq!(read(json!({"offset": 2}), "2\ta"), None);
        assert_eq!(read(json!({}), "1\ta\n[Truncated: PARTIAL view]"), None);

        let write = json!({"content": "\u{feff}a\r\nb"});
        assert_eq!(after("Write", &write, "", None), Some("a\nb".into()));
        let edit = |all: Value| json!({"old_string": "a", "new_string": "b", "replace_all": all});
        let edited =
            |all, before: Option<&str>| after("Edit", &edit(all), "", before.map(str::to_owned));
        assert_eq!(edited(json!(false), Some("a a")), Some("b a".into()));
        assert_eq!(edited(json!("true"), Some("a a")), Some("b b".into()));
        assert_eq!(edited(json!(false), Some("c")), None);
        assert_eq!(edited(json!(false), None), None);
        assert_eq!(after("NotebookEdit", &json!({}), "", Some("a".into())), None);
    }
}
