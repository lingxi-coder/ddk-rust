// Modified for DDK from ADK-Rust 77ec8a22 (crate name).
#[cfg(feature = "skills")]
pub(crate) use ddk_skill::{SelectionPolicy, SkillIndex, apply_skill_injection, load_skill_index};

#[cfg(not(feature = "skills"))]
mod disabled {
    use ddk_core::Content;

    #[derive(Debug, Clone, Default)]
    pub(crate) struct SelectionPolicy {
        _disabled: (),
    }

    #[derive(Debug, Clone, Default)]
    pub(crate) struct SkillIndex {
        _disabled: (),
    }

    pub(crate) fn apply_skill_injection(
        _content: &mut Content,
        _index: &SkillIndex,
        _policy: &SelectionPolicy,
        _max_injected_chars: usize,
    ) -> Option<()> {
        None
    }
}

#[cfg(not(feature = "skills"))]
pub(crate) use disabled::{SelectionPolicy, SkillIndex, apply_skill_injection};
