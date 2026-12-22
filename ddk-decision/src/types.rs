use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::DecisionError;

const MAX_QUESTIONS: usize = 400;
const MAX_OPTIONS: usize = 255;
const MAX_LEVELS: usize = 10;
const MAX_IMAGES: usize = 8;
const MAX_IMAGE_BYTES: usize = 12 * 1024 * 1024;

/// Evidence and the questions to answer about it.
///
/// It names no model, account or endpoint, and unknown fields are refused, so evidence from an
/// untrusted source cannot choose where it is sent.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Input {
    /// The evidence, as text or JSON.
    pub state: Value,
    /// Images that belong to the evidence.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub images: Vec<Image>,
    /// The questions, each under a name its answer comes back under.
    pub questions: BTreeMap<String, Question>,
}

/// An inline PNG or JPEG. Nothing is fetched on the caller's behalf.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Image {
    /// A `data:image/png;base64,` or `data:image/jpeg;base64,` URL.
    pub data_url: String,
}

/// One question about the evidence.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Question {
    /// How likely a statement is true.
    Binary {
        /// The statement.
        instructions: String,
    },
    /// Which of the named options fits.
    Choice {
        /// What to choose by.
        instructions: String,
        /// Each option's id and what it means.
        options: BTreeMap<String, String>,
    },
    /// Where on a rubric the evidence stands.
    Score {
        /// What is scored.
        instructions: String,
        /// What each level means, from level zero up.
        levels: Vec<String>,
    },
}

/// The answer to one question. A statistic the provider did not report stays absent.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Answer {
    /// The model declined this question.
    Refused {
        /// Why, when it said so.
        reason: Option<String>,
    },
    /// The answer to a [`Question::Binary`].
    Binary {
        /// How likely the statement is true, from zero to one.
        probability: f64,
    },
    /// The answer to a [`Question::Choice`].
    Choice {
        /// The chosen option's id.
        option: String,
        /// The probability of every option.
        probabilities: Option<BTreeMap<String, f64>>,
        /// How sure the model is, from zero to one.
        confidence: Option<f64>,
    },
    /// The answer to a [`Question::Score`].
    Score {
        /// The expected level, which can lie between two.
        value: f64,
        /// The probability of every level.
        probabilities: Option<Vec<f64>>,
        /// How sure the model is, from zero to one.
        confidence: Option<f64>,
    },
}

/// The answers to an [`Input`]'s questions.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Response {
    /// One answer per question, under the question's name.
    pub answers: BTreeMap<String, Answer>,
    /// What the call used.
    #[serde(default)]
    pub usage: Usage,
    /// The model that answered, as the provider names it.
    #[serde(default)]
    pub actual_model: Option<String>,
    /// How long the call took.
    #[serde(default)]
    pub elapsed_ms: u64,
}

/// The tokens a call used. An absent count is unknown, not zero.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Usage {
    /// Tokens read.
    pub input_tokens: Option<u64>,
    /// Tokens written.
    pub output_tokens: Option<u64>,
}

impl Input {
    /// Checks the evidence and the questions, before anything is sent.
    ///
    /// # Errors
    ///
    /// Names the first rule that is broken.
    pub fn validate(&self) -> Result<(), DecisionError> {
        let inline = |image: &Image| {
            image.data_url.len() <= MAX_IMAGE_BYTES
                && ["data:image/png;base64,", "data:image/jpeg;base64,"]
                    .iter()
                    .any(|prefix| image.data_url.starts_with(prefix))
        };
        if self.images.len() > MAX_IMAGES || !self.images.iter().all(inline) {
            return Err(invalid(format!(
                "images must be at most {MAX_IMAGES} inline PNG or JPEG data URLs of up to 12 MiB"
            )));
        }
        validate_questions(&self.questions)
    }
}

impl Response {
    /// Checks that every question has one answer of its own kind, with values in range.
    ///
    /// # Errors
    ///
    /// Names the first question whose answer does not fit.
    pub fn validate_for(
        &self,
        questions: &BTreeMap<String, Question>,
    ) -> Result<(), DecisionError> {
        validate_questions(questions)?;
        if self.answers.keys().ne(questions.keys()) {
            return Err(invalid("the answers do not match the questions"));
        }
        for (name, question) in questions {
            if !fits(question, &self.answers[name]) {
                return Err(invalid(format!("invalid answer for question {name}")));
            }
        }
        Ok(())
    }
}

fn invalid(message: impl Into<String>) -> DecisionError {
    DecisionError::Invalid(message.into())
}

fn validate_questions(questions: &BTreeMap<String, Question>) -> Result<(), DecisionError> {
    let blank = |text: &String| text.trim().is_empty();
    if questions.is_empty() || questions.len() > MAX_QUESTIONS || questions.keys().any(blank) {
        return Err(invalid(format!("ask between one and {MAX_QUESTIONS} named questions")));
    }
    for (name, question) in questions {
        let instructions = match question {
            Question::Binary { instructions } => instructions,
            Question::Choice { instructions, options } => {
                if options.is_empty() || options.len() > MAX_OPTIONS || options.keys().any(blank) {
                    return Err(invalid(format!(
                        "question {name} needs between one and {MAX_OPTIONS} named options"
                    )));
                }
                instructions
            }
            Question::Score { instructions, levels } => {
                if !(2..=MAX_LEVELS).contains(&levels.len()) || levels.iter().any(blank) {
                    return Err(invalid(format!(
                        "question {name} needs between two and {MAX_LEVELS} described levels"
                    )));
                }
                instructions
            }
        };
        if blank(instructions) {
            return Err(invalid(format!("question {name} has no instructions")));
        }
    }
    Ok(())
}

fn fits(question: &Question, answer: &Answer) -> bool {
    match (question, answer) {
        (_, Answer::Refused { .. }) => true,
        (Question::Binary { .. }, Answer::Binary { probability }) => is_probability(*probability),
        (
            Question::Choice { options, .. },
            Answer::Choice { option, probabilities, confidence },
        ) => {
            options.contains_key(option)
                && confidence.is_none_or(is_probability)
                && probabilities.as_ref().is_none_or(|all| {
                    all.keys().eq(options.keys()) && is_distribution(all.values().copied())
                })
        }
        (Question::Score { levels, .. }, Answer::Score { value, probabilities, confidence }) => {
            (0.0..=(levels.len() - 1) as f64).contains(value)
                && confidence.is_none_or(is_probability)
                && probabilities.as_ref().is_none_or(|all| {
                    all.len() == levels.len() && is_distribution(all.iter().copied())
                })
        }
        _ => false,
    }
}

fn is_probability(value: f64) -> bool {
    (0.0..=1.0).contains(&value)
}

fn is_distribution(mut values: impl Iterator<Item = f64>) -> bool {
    let sum = values.try_fold(0.0, |sum, value| is_probability(value).then_some(sum + value));
    sum.is_some_and(|sum| (sum - 1.0_f64).abs() <= 1e-6)
}
