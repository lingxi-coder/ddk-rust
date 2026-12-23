//! What an agent gets again after a summary, by the rules of LingXi's engine.
//!
//! A [toolset](ddk_core::Toolset::after_compaction) knows which files its agent has read or which
//! skills it has loaded. The engine knows how many of them, and how much of each, fit beside the
//! summary.

use std::path::PathBuf;

use compaction::post_compact::stage_post_compact_skills;
use compaction::{
    FileRestoreCandidate, POST_COMPACT_MAX_TOKENS_PER_FILE, POST_COMPACT_MAX_TOKENS_PER_SKILL,
    POST_COMPACT_TOKEN_BUDGET, SkillRestoreCandidate, render_invoked_skills_attachment,
    select_post_compact_files, truncate_skill_content,
};
use ddk_core::{Content, Part};
use lingxi_core::types::utf16_json::Utf16JsonProjection as Json;
use serde_json::Value;

pub use compaction::estimate_content_tokens as estimate_tokens;

/// The most tokens of one file.
pub const MOST_TOKENS_PER_FILE: u64 = POST_COMPACT_MAX_TOKENS_PER_FILE;

/// The most tokens of all files together.
pub const MOST_TOKENS_OF_FILES: u64 = POST_COMPACT_TOKEN_BUDGET;

/// A file that an agent has read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReadFile {
    /// Where the file is.
    pub path: PathBuf,
    /// When it was changed last, in milliseconds since 1970.
    pub changed_at_ms: i64,
}

/// The files that an agent gets again: the five that were changed last, without those in `kept`,
/// which it still has before it.
///
/// # Example
///
/// ```rust
/// use ddk_compaction::restore::{ReadFile, recent_files};
///
/// let read = [("/notes.md", 1), ("/plan.md", 2)]
///     .map(|(path, changed_at_ms)| ReadFile { path: path.into(), changed_at_ms });
/// assert_eq!(recent_files(read.to_vec(), &[])[0], read[1].path);
/// assert_eq!(recent_files(read.to_vec(), &[read[1].path.clone()]), [read[0].path.clone()]);
/// ```
pub fn recent_files(read: Vec<ReadFile>, kept: &[PathBuf]) -> Vec<PathBuf> {
    let candidates = read.into_iter().map(|file| FileRestoreCandidate {
        path: file.path,
        content: String::new(),
        timestamp_ms: file.changed_at_ms,
    });
    let chosen = select_post_compact_files(candidates.collect(), kept);
    chosen.into_iter().map(|file| file.path).collect()
}

/// A skill that an agent has loaded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoadedSkill {
    /// The name of the skill.
    pub name: String,
    /// Where it is.
    pub path: PathBuf,
    /// What it tells the agent.
    pub text: String,
    /// When the agent loaded it. Later skills come first when there is no room for all.
    pub order: i64,
}

/// The skills as an agent gets them again, a long one shortened, without those whose text `kept`
/// still has. None when there is nothing to give back.
///
/// # Example
///
/// ```rust
/// use ddk_compaction::restore::{LoadedSkill, loaded_skills};
///
/// let skill = LoadedSkill {
///     name: "release".into(),
///     path: "/skills/release/SKILL.md".into(),
///     text: "Tag the version first.".into(),
///     order: 1,
/// };
/// let again = loaded_skills(vec![skill.clone()], &[]).unwrap();
/// assert!(again.parts[0].text().unwrap().contains("### Skill: release"));
/// assert!(loaded_skills(vec![skill], &[again]).is_none());
/// ```
pub fn loaded_skills(skills: Vec<LoadedSkill>, kept: &[Content]) -> Option<Content> {
    let candidates = skills.into_iter().filter_map(|skill| {
        let content = Json::from(skill.text.as_str());
        let short = truncate_skill_content(&content, POST_COMPACT_MAX_TOKENS_PER_SKILL);
        let is_kept = [skill.text.as_str(), short.string_at("")?].iter().any(|text| {
            kept.iter().flat_map(|content| &content.parts).any(|part| says(part, text))
        });
        (!is_kept).then(|| SkillRestoreCandidate {
            key: skill.name.encode_utf16().collect(),
            name: Json::from(skill.name),
            path: skill.path,
            content,
            invoked_at_ms: skill.order,
            activation_id: None,
        })
    });
    let (chosen, _) = stage_post_compact_skills(candidates.collect(), &[]);
    let text = render_invoked_skills_attachment(&chosen)?;
    Some(Content::new("user").with_text(text.string_at("")?))
}

/// Whether `text` stands in a message or in what a tool answered.
fn says(part: &Part, text: &str) -> bool {
    fn holds(value: &Value, text: &str) -> bool {
        match value {
            Value::String(told) => told.contains(text),
            Value::Array(items) => items.iter().any(|item| holds(item, text)),
            Value::Object(fields) => fields.values().any(|field| holds(field, text)),
            _ => false,
        }
    }
    match part {
        Part::Text { text: told } => told.contains(text),
        Part::FunctionResponse { function_response, .. } => {
            holds(&function_response.response, text)
        }
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use ddk_core::FunctionResponseData;
    use serde_json::json;

    use super::*;

    fn skill(name: &str, text: String, order: i64) -> LoadedSkill {
        LoadedSkill { name: name.to_owned(), path: format!("/skills/{name}").into(), text, order }
    }

    fn names(content: &Content) -> Vec<&str> {
        let text = content.parts[0].text().unwrap();
        text.lines().filter_map(|line| line.strip_prefix("### Skill: ")).collect()
    }

    #[test]
    fn a_skill_that_the_agent_still_has_is_not_given_twice() {
        let answer = json!({"skillName": "tag", "instructions": "Tag the version."});
        let kept = Part::FunctionResponse {
            function_response: FunctionResponseData::new("load_skill", answer),
            id: None,
            annotations: None,
        };
        let kept = Content { role: "function".to_owned(), parts: vec![kept] };
        let skills = || {
            let texts = [("tag", "Tag the version."), ("push", "Push it."), ("empty", "")];
            texts.map(|(name, text)| skill(name, text.to_owned(), 1)).to_vec()
        };
        assert_eq!(names(&loaded_skills(skills(), &[]).unwrap()), ["tag", "push"]);
        let again = loaded_skills(skills(), std::slice::from_ref(&kept)).unwrap();
        assert_eq!(names(&again), ["push"]);
        assert!(loaded_skills(skills(), &[kept, again]).is_none());
    }

    #[test]
    fn long_skills_are_shortened_and_the_last_ones_go_first() {
        let long = |n: i64| skill(&n.to_string(), format!("rule {n}. ").repeat(5_000), n);
        let given = loaded_skills((1..=6).map(long).collect(), &[]).unwrap();
        assert_eq!(names(&given), ["6", "5", "4", "3", "2"]);
        let text = given.parts[0].text().unwrap();
        assert_eq!(text.matches("skill content truncated for compaction").count(), 5);
        assert!(estimate_tokens(text) < 5 * 5_000 + 500);
        // A shortened one is known again.
        assert_eq!(names(&loaded_skills(vec![long(1), long(6)], &[given]).unwrap()), ["1"]);
    }

    #[test]
    fn the_files_changed_last_come_back() {
        let read = (1..=7).map(|n| ReadFile { path: format!("/{n}").into(), changed_at_ms: n });
        let kept = [PathBuf::from("/6")];
        let again = recent_files(read.collect(), &kept);
        assert_eq!(again, ["/7", "/5", "/4", "/3", "/2"].map(PathBuf::from));
    }
}
