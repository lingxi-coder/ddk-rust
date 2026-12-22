//! What counts as a valid question and a valid answer.
use std::collections::BTreeMap;

use ddk_decision::{Answer, Image, Input, Question, Response, Usage};
use serde_json::json;

fn questions() -> BTreeMap<String, Question> {
    BTreeMap::from([
        ("safe".into(), Question::Binary { instructions: "Is this safe?".into() }),
        (
            "route".into(),
            Question::Choice {
                instructions: "Choose a route".into(),
                options: BTreeMap::from([
                    ("a".into(), "Route A".into()),
                    ("b".into(), "Route B".into()),
                ]),
            },
        ),
        (
            "priority".into(),
            Question::Score {
                instructions: "Rate urgency".into(),
                levels: vec!["low".into(), "high".into()],
            },
        ),
    ])
}

fn response() -> Response {
    Response {
        answers: BTreeMap::from([
            ("safe".into(), Answer::Binary { probability: 0.8 }),
            (
                "route".into(),
                Answer::Choice { option: "a".into(), probabilities: None, confidence: None },
            ),
            (
                "priority".into(),
                Answer::Score { value: 0.5, probabilities: Some(vec![0.5, 0.5]), confidence: None },
            ),
        ]),
        usage: Usage { input_tokens: Some(20), output_tokens: None },
        actual_model: None,
        elapsed_ms: 0,
    }
}

fn with(name: &str, answer: Answer) -> Response {
    let mut changed = response();
    changed.answers.insert(name.into(), answer);
    changed
}

fn rejected(response: Response) {
    assert!(response.validate_for(&questions()).is_err(), "{response:?}");
}

#[test]
fn a_statistic_the_provider_left_out_stays_absent() {
    let response = response();
    response.validate_for(&questions()).unwrap();
    let stored = serde_json::to_string(&response).unwrap();
    assert_eq!(serde_json::from_str::<Response>(&stored).unwrap(), response);
    assert!(stored.contains(r#""output_tokens":null"#) && stored.contains(r#""confidence":null"#));
}

#[test]
fn every_question_needs_one_answer_of_its_own_kind() {
    let mut missing = response();
    missing.answers.remove("safe");
    rejected(missing);
    rejected(with("other", Answer::Binary { probability: 0.5 }));
    rejected(with("safe", Answer::Score { value: 0.5, probabilities: None, confidence: None }));
    let outside =
        Answer::Choice { option: "outside".into(), probabilities: None, confidence: None };
    rejected(with("route", outside));
    with("route", Answer::Refused { reason: None }).validate_for(&questions()).unwrap();
}

#[test]
fn numbers_out_of_range_are_rejected() {
    for probability in [f64::NAN, f64::INFINITY, -0.1, 1.1] {
        rejected(with("safe", Answer::Binary { probability }));
    }
    for (value, confidence) in [(2.0, None), (f64::NAN, None), (0.5, Some(f64::NAN))] {
        rejected(with("priority", Answer::Score { value, probabilities: None, confidence }));
    }
    for all in [
        BTreeMap::from([("a".into(), 1.0)]),
        BTreeMap::from([("a".into(), 0.8), ("b".into(), 0.8)]),
    ] {
        let answer =
            Answer::Choice { option: "a".into(), probabilities: Some(all), confidence: None };
        rejected(with("route", answer));
    }
    let uneven =
        Answer::Score { value: 0.5, probabilities: Some(vec![0.5, 0.25, 0.25]), confidence: None };
    rejected(with("priority", uneven));
}

#[test]
fn a_question_that_cannot_be_answered_is_refused() {
    let input = |questions| Input { state: json!("evidence"), images: vec![], questions };
    let statement = Question::Binary { instructions: "Check".into() };
    let choice = |options| Question::Choice { instructions: "Choose".into(), options };
    let score = |levels| Question::Score { instructions: "Score".into(), levels };
    let one = |question| BTreeMap::from([("question".to_owned(), question)]);
    for questions in [
        BTreeMap::new(),
        BTreeMap::from([(" ".into(), statement.clone())]),
        (0..401).map(|id| (id.to_string(), statement.clone())).collect(),
        one(Question::Binary { instructions: " ".into() }),
        one(choice(BTreeMap::new())),
        one(choice(BTreeMap::from([(" ".into(), "Unnamed".into())]))),
        one(score(vec!["Only level".into()])),
        one(score(vec!["Low".into(), " ".into()])),
        one(score(vec!["Level".into(); 11])),
    ] {
        assert!(input(questions.clone()).validate().is_err(), "{questions:?}");
    }
    input(questions()).validate().unwrap();
}

#[test]
fn only_inline_pictures_are_taken() {
    let with_image = |data_url: &str, count| Input {
        state: json!(null),
        images: vec![Image { data_url: data_url.into() }; count],
        questions: questions(),
    };
    with_image("data:image/png;base64,AA==", 8).validate().unwrap();
    for (data_url, count) in [
        ("https://example.invalid/image.png", 1),
        ("data:image/gif;base64,AA==", 1),
        ("data:image/png;base64,AA==", 9),
    ] {
        assert!(with_image(data_url, count).validate().is_err());
    }
}
