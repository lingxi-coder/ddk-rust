//! Shared scanning for pinned framing and report rules. A failed scan must
//! discard the whole block, including any matches already collected.

use fancy_regex::{Regex, RegexBuilder};
use std::ops::Range;

pub(super) const BACKTRACK_LIMIT: usize = 1_000_000;
pub(super) const WITHHELD: &str = "[Content withheld because the safety check could not finish.]";

#[derive(Debug, Clone, Copy)]
pub(super) struct ScanError;
pub(super) type ScanResult<T> = Result<T, ScanError>;

impl From<fancy_regex::Error> for ScanError {
    fn from(_: fancy_regex::Error) -> Self {
        Self
    }
}

/// Searching the whole input with a backtracking expression spends budget on
/// ordinary non-matching characters. Find starts with a regular expression,
/// then check the original rule at each candidate, retaining lookbehind.
pub(super) struct CandidateRegex {
    starts: Regex,
    anchored: Regex,
}

impl CandidateRegex {
    /// Exercise the real budget error on a short, ordinary branch choice.
    #[cfg(test)]
    pub(super) fn zero_budget() -> Self {
        Self {
            starts: Regex::new("!").unwrap(),
            anchored: RegexBuilder::new(r"\G!(?:(?=x)x|y)")
                .backtrack_limit(0)
                .build()
                .unwrap(),
        }
    }

    pub(super) fn compile(
        source: &str,
        starts: &str,
        ignore_case: bool,
        delegate_bytes: usize,
    ) -> ScanResult<Self> {
        let build = |pattern: &str| {
            RegexBuilder::new(pattern)
                .case_insensitive(ignore_case)
                .delegate_size_limit(delegate_bytes)
                .backtrack_limit(BACKTRACK_LIMIT)
                .build()
        };
        Ok(Self {
            starts: build(starts)?,
            anchored: build(&format!(r"\G(?:{source})"))?,
        })
    }

    /// Each pinned tag consumes one opening character followed by assertions.
    /// Use its own full Unicode class, including all non-ASCII variants.
    pub(super) fn tag(source: &str, delegate_bytes: usize) -> ScanResult<Self> {
        let (class, _) = source.split_once(r"(?!\\)").ok_or(ScanError)?;
        if !class.starts_with('[') || !class.ends_with(']') {
            return Err(ScanError);
        }
        Self::compile(source, class, true, delegate_bytes)
    }

    pub(super) fn for_each_match(
        &self,
        text: &str,
        mut visit: impl FnMut(Range<usize>) -> ScanResult<()>,
    ) -> ScanResult<()> {
        let mut consumed = 0;
        for candidate in self.starts.find_iter(text) {
            let start = candidate?.start();
            if start < consumed {
                continue;
            }
            if let Some(found) = self.anchored.find_from_pos(text, start)? {
                consumed = found.end();
                visit(found.range())?;
            }
        }
        Ok(())
    }
}
