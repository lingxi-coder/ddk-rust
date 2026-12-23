//! The files an agent sees again once a summary has taken the place of what it had read, by the
//! rules of LingXi's orchestrator (`restore_post_compact_files_arm` in
//! `conversation/compaction.rs`).

use std::collections::{HashMap, HashSet};
use std::fs::File;
use std::io::Read as _;
use std::path::{Component, Path, PathBuf};
use std::sync::PoisonError;

use ddk_compaction::restore::{
    MOST_TOKENS_OF_FILES, MOST_TOKENS_PER_FILE, ReadFile, estimate_tokens, recent_files,
};
use ddk_core::{Content, Part};
use orchestrator::prompt::sanitize::escape_reminder_path;
use serde_json::{Value, json};
use tool_api::read_file_state::{
    ReadFileEntry, ReadFileIdentity, mtime_ms_floor, opened_read_file_identity,
    set_from_opened_file,
};
use tool_file::file_meta::{decode_native_text_units, normalize_to_lf_units};
use tool_file::read::{EMPTY_FILE_WARNING, MAX_FILE_READ_SIZE, add_line_numbers, is_dedup_result};

use crate::session::{AgentTools, Engine};

/// The files that the agent of `tools` has read or written and that were changed last, as they
/// are now. A long one is only mentioned. What the agent knew of any other file is forgotten: it
/// reads the file anew before it changes it.
///
/// `kept` is what stays of the conversation. LingXi also leaves out its memory files, which each
/// of its prompts has; an agent of DDK knows them only when it has read them.
pub(crate) async fn files(engine: &Engine, tools: &AgentTools, kept: &[Content]) -> Vec<Content> {
    let Some(reader) = tools.offered(engine).into_iter().find(|tool| tool.name() == "Read") else {
        return Vec::new();
    };
    let known: Vec<(PathBuf, ReadFileEntry)> = {
        let mut reads = tools.reads.lock().unwrap_or_else(PoisonError::into_inner);
        let paths = reads.keys().into_iter();
        let known = paths.filter_map(|path| reads.remove(&path).map(|entry| (path, entry)));
        let known = known.collect();
        reads.drain().for_each(drop);
        known
    };
    let read = known
        .iter()
        .map(|(path, entry)| ReadFile { path: path.clone(), changed_at_ms: entry.mtime_ms });
    let chosen = recent_files(read.collect(), &shown_in(kept, &tools.root));
    let known: HashMap<_, _> = known.into_iter().collect();

    let mut given = Vec::new();
    // Of all files together, and of those that the agent could read again without missing a change.
    let (mut left, mut left_for_unchanged) = (MOST_TOKENS_OF_FILES, MOST_TOKENS_PER_FILE);
    for path in chosen {
        // The rules may no longer allow it, or the file is gone.
        let Ok(Some(file)) = reader.open_file_for_compaction(&path).await else { continue };
        let now = tokio::task::spawn_blocking(move || Current::of(file)).await;
        let Ok(Ok(now)) = now else { continue };
        let tokens = now.tokens(&path);
        let is_unchanged = !now.is_cut && known[&path].content.encode_utf16().eq(now.units());
        let is_short = !now.is_cut
            && tokens <= MOST_TOKENS_PER_FILE
            && !(is_unchanged && tokens > left_for_unchanged);
        if is_short && is_unchanged {
            left_for_unchanged -= tokens;
        }
        let text = String::from_utf16_lossy(&now.text);
        let cost = size(&path, is_short.then_some(&text), &tools.root);
        if cost > left {
            continue;
        }
        left -= cost;
        if !is_short {
            given.push(mention(&path));
            continue;
        }
        given.push(show(&path, &text));
        let entry = ReadFileEntry {
            content: text,
            mtime_ms: now.changed_at_ms,
            offset: None,
            limit: None,
            from_read: true,
            seeded_from_context: false,
            is_partial_view: false,
        };
        let asked = vec![path.clone()];
        set_from_opened_file(&tools.reads, path, entry, asked, Some(now.text), now.identity);
    }
    given
}

/// The files that calls of `Read` in `kept` still show.
fn shown_in(kept: &[Content], root: &Path) -> Vec<PathBuf> {
    let parts = || kept.iter().flat_map(|content| &content.parts);
    // A result that only says "unchanged" depends on an earlier one, which may be gone.
    let without_text: HashSet<_> = parts()
        .filter_map(|part| match part {
            Part::FunctionResponse { function_response: result, id: Some(id), .. } => {
                result.response.as_str().is_some_and(is_dedup_result).then_some(id)
            }
            _ => None,
        })
        .collect();
    let read = parts().filter_map(|part| match part {
        Part::FunctionCall { name, args, id, .. }
            if name == "Read" && !id.as_ref().is_some_and(|id| without_text.contains(id)) =>
        {
            args["file_path"].as_str()
        }
        _ => None,
    });
    read.map(|path| tool_file::normalize_model_file_path(path, root)).collect()
}

/// A file as `Read` would show it now.
struct Current {
    text: Vec<u16>,
    /// Whether there is more than `Read` takes in.
    is_cut: bool,
    changed_at_ms: i64,
    identity: Option<ReadFileIdentity>,
}

impl Current {
    fn of(file: File) -> std::io::Result<Self> {
        let identity = opened_read_file_identity(&file).ok();
        // Asked before the text is read, so that a change meanwhile is noticed later.
        let changed_at_ms = file.metadata()?.modified().map_or(i64::MIN, mtime_ms_floor);
        let mut bytes = Vec::new();
        file.take(MAX_FILE_READ_SIZE + 1).read_to_end(&mut bytes)?;
        let is_cut = bytes.len() as u64 > MAX_FILE_READ_SIZE;
        bytes.truncate(MAX_FILE_READ_SIZE as usize);
        let text = decode_native_text_units(&bytes);
        let mut text = normalize_to_lf_units(text.strip_prefix(&[0xfeff]).unwrap_or(&text));
        if text.last() == Some(&u16::from(b'\r')) {
            text.pop();
        }
        Ok(Self { text, is_cut, changed_at_ms, identity })
    }

    fn units(&self) -> impl Iterator<Item = u16> {
        self.text.iter().copied()
    }

    fn tokens(&self, path: &Path) -> u64 {
        let extension = path.extension().and_then(|extension| extension.to_str());
        let units_per_token = match extension.map(str::to_ascii_lowercase).as_deref() {
            Some("json" | "jsonl" | "jsonc") => 2,
            _ => 4,
        };
        (self.text.len() as u64 + units_per_token / 2) / units_per_token
    }
}

/// The tokens that LingXi counts for a file: those of the record it keeps of it.
fn size(path: &Path, text: Option<&str>, root: &Path) -> u64 {
    let mut record = match text {
        Some(text) => {
            let lines = text.split('\n').count();
            json!({ "type": "file", "filename": path, "content": { "type": "text", "file": {
                "filePath": path, "content": text,
                "numLines": lines, "startLine": 1, "totalLines": lines,
            } } })
        }
        None => json!({ "type": "compact_file_reference", "filename": path }),
    };
    record["displayPath"] = json!(from_folder(path, root));
    let record = json!({
        "attachment": record,
        "type": "attachment",
        "uuid": uuid::Uuid::nil().to_string(),
        "timestamp": "2026-01-01T00:00:00.000Z",
    });
    estimate_tokens(&record.to_string())
}

/// `path` as seen from `root`.
fn from_folder(path: &Path, root: &Path) -> PathBuf {
    let common = root.components().zip(path.components()).take_while(|(a, b)| a == b).count();
    let up = root.components().skip(common).map(|_| Component::ParentDir);
    up.chain(path.components().skip(common)).collect()
}

const ASKED: [&str; 2] = [
    "<system-reminder>\nCalled the Read tool with the following input: ",
    "\n</system-reminder>\n",
];
const ANSWERED: [&str; 2] =
    ["<system-reminder>\nResult of calling the Read tool:\n", "\n</system-reminder>"];

/// The file `path` with its `text`, in LingXi's words.
fn show(path: &Path, text: &str) -> Content {
    let lines = match text {
        "" => EMPTY_FILE_WARNING.to_owned(),
        text => add_line_numbers(text, 1),
    };
    let call = json!({ "file_path": path });
    Content::new("user")
        .with_text(format!("{}{call}{}", ASKED[0], ASKED[1]))
        .with_text(format!("{}{lines}{}", ANSWERED[0], ANSWERED[1]))
}

/// The arguments and the result of `Read` that `content` holds when [`show`] made it.
pub(crate) fn as_read(content: &Content) -> Option<(Value, &str)> {
    fn within<'a>(text: &'a str, [start, end]: [&str; 2]) -> Option<&'a str> {
        text.strip_prefix(start)?.strip_suffix(end)
    }
    let [Part::Text { text: call }, Part::Text { text: result }] = &content.parts[..] else {
        return None;
    };
    let call = serde_json::from_str(within(call, ASKED)?).ok()?;
    Some((call, within(result, ANSWERED)?))
}

/// Says in LingXi's words that the agent had read the file `path`.
fn mention(path: &Path) -> Content {
    let path = escape_reminder_path(&path.to_string_lossy());
    Content::new("user").with_text(format!(
        "<system-reminder>\nNote: {path} was read before the last conversation was summarized, \
         but the contents are too large to include. Use Read tool if you need to access it.\
         \n</system-reminder>"
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn texts(content: &Content) -> Vec<&str> {
        content.parts.iter().filter_map(Part::text).collect()
    }

    /// The words of LingXi's fixture `file_attachment_2_1_287.json`.
    #[test]
    fn a_file_is_shown_in_lingxis_words() {
        let path = Path::new("/repo/pkg/DDK.md");
        let shown = show(path, " \nFolder guidance\n\t");
        let [call, result] = texts(&shown)[..] else { panic!("{shown:?}") };
        let asked = "<system-reminder>\nCalled the Read tool with the following input: \
                     {\"file_path\":\"/repo/pkg/DDK.md\"}\n</system-reminder>\n";
        assert_eq!(call, asked);
        let numbered = "1\t \n2\tFolder guidance\n3\t\t";
        let answered = |text: &str| {
            format!(
                "<system-reminder>\nResult of calling the Read tool:\n{text}\n</system-reminder>"
            )
        };
        assert_eq!(result, answered(numbered));
        assert_eq!(as_read(&shown), Some((json!({"file_path": path}), numbered)));
        let empty = "<system-reminder>Warning: the file exists but the contents are \
                     empty.</system-reminder>";
        assert_eq!(texts(&show(path, ""))[1], answered(empty));

        let mentioned = "<system-reminder>\nNote: /repo/pkg/DDK.md was read before the last \
                         conversation was summarized, but the contents are too large to include. \
                         Use Read tool if you need to access it.\n</system-reminder>";
        assert_eq!(texts(&mention(path)), [mentioned]);
        assert_eq!(as_read(&mention(path)), None);
        assert_eq!(texts(&mention(Path::new("/a\n<b>")))[0].lines().count(), 3);
    }

    #[test]
    fn a_path_is_named_from_the_folder_of_the_tools() {
        let from = |path| from_folder(Path::new(path), Path::new("/home/ana/shop"));
        assert_eq!(from("/home/ana/shop/src/lib.rs"), Path::new("src/lib.rs"));
        assert_eq!(from("/home/ben/notes"), Path::new("../../ben/notes"));
    }

    #[test]
    fn a_file_that_the_agent_still_sees_is_not_shown_again() {
        let call = |id: &str, name: &str, path: &str| Part::FunctionCall {
            name: name.to_owned(),
            args: json!({"file_path": path}),
            id: Some(id.to_owned()),
            thought_signature: None,
        };
        let result = |id: &str, text: &str| Part::FunctionResponse {
            function_response: ddk_core::FunctionResponseData::new("Read", json!(text)),
            id: Some(id.to_owned()),
            annotations: None,
        };
        let kept = [
            Content {
                role: "model".to_owned(),
                parts: vec![
                    call("1", "Read", "/a"),
                    call("2", "Read", "b/../c"),
                    call("3", "Edit", "/d"),
                    call("4", "Read", "/e"),
                ],
            },
            Content {
                role: "function".to_owned(),
                parts: vec![result("1", "1\ta"), result("4", tool_file::read::FILE_UNCHANGED_STUB)],
            },
        ];
        assert_eq!(shown_in(&kept, Path::new("/root")), [Path::new("/a"), Path::new("/root/c")]);
    }
}
