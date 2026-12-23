//! An ID of its own for each tool call of a session.

use std::collections::{HashMap, HashSet};

use ddk_core::{Content, Part, Session, is_outcome_unknown};
use serde_json::Value;

/// The IDs of the calls one run of an agent takes from its model.
///
/// Some providers repeat their call IDs, for example by numbering the calls of each answer. A
/// session tells its calls apart by ID: the action ledger would answer a new call under a used
/// ID with the outcome of the earlier one, and never run it.
#[derive(Default)]
pub(crate) struct CallIds {
    /// The calls of the run's earlier answers.
    earlier: HashSet<String>,
    /// What the calls of the current answer go by, under the ID each came with.
    given: HashMap<String, Vec<String>>,
    /// How many calls have come with an ID.
    seen: HashMap<String, usize>,
}

impl CallIds {
    /// Starts on the model's next answer.
    pub(crate) fn next_answer(&mut self) {
        self.earlier.extend(self.given.drain().flat_map(|(_, given)| given));
        self.seen.clear();
    }

    /// Gives each call of `content` whose ID is taken another one. `whole` marks content that
    /// repeats all the answer has said so far, where a call keeps the ID it was given then.
    ///
    /// The model may ask for a call again because its outcome, in `history`, is unknown. That
    /// call keeps its ID: it may have taken effect, so the ledger has to stop it.
    pub(crate) fn tell_apart(
        &mut self,
        content: Option<&mut Content>,
        whole: bool,
        session: &dyn Session,
        history: &[Content],
    ) {
        if whole {
            self.seen.clear();
        }
        for part in content.into_iter().flat_map(|content| &mut content.parts) {
            let Part::FunctionCall { name, args, id: Some(id), .. } = part else { continue };
            let seen = self.seen.entry(id.clone()).or_default();
            *seen += 1;
            let given = self.given.get(id.as_str()).and_then(|given| given.get(*seen - 1));
            if let Some(given) = given {
                id.clone_from(given);
                continue;
            }
            let free = |id: &str| {
                !self.earlier.contains(id)
                    && !self.given.values().flatten().any(|given| given == id)
                    && !session.has_tool_call(id)
            };
            let again = || self.earlier.contains(id.as_str()) && in_doubt(history, id, name, args);
            let own = if free(id) || again() {
                id.clone()
            } else {
                let own = (2..).map(|number| format!("{id}_{number}")).find(|id| free(id));
                let own = own.expect("the numbers do not run out");
                tracing::debug!(tool.name = %name, call.id = %id, call.own_id = %own, "the provider repeats a call ID");
                own
            };
            self.given.entry(std::mem::replace(id, own.clone())).or_default().push(own);
        }
    }
}

/// Whether the latest answer to this very call, made under `id`, is that its outcome is unknown.
fn in_doubt(history: &[Content], id: &str, name: &str, args: &Value) -> bool {
    let parts = || history.iter().flat_map(|content| &content.parts);
    let answer = parts().rev().find_map(|part| match part {
        Part::FunctionResponse { id: Some(of), function_response, .. } if of == id => {
            Some(&function_response.response)
        }
        _ => None,
    });
    answer.is_some_and(is_outcome_unknown)
        && parts().any(|part| match part {
            Part::FunctionCall { id: Some(of), name: tool, args: with, .. } => {
                of == id && tool == name && with == args
            }
            _ => false,
        })
}
