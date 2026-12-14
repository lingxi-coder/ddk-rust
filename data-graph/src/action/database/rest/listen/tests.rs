use super::*;

fn message(response: Response) -> fs::ListenResponse {
    fs::ListenResponse { response_type: Some(response) }
}
fn target_change(kind: Change, token: Vec<u8>) -> fs::ListenResponse {
    message(Response::TargetChange(fs::TargetChange {
        target_change_type: kind as i32,
        resume_token: token,
        ..Default::default()
    }))
}
fn write(version: i64) -> fs::ListenResponse {
    let doc = fs::Document {
        name: "a".into(),
        update_time: Some(gcloud_sdk::prost_types::Timestamp { seconds: version, nanos: 0 }),
        ..Default::default()
    };
    message(Response::DocumentChange(fs::DocumentChange {
        document: Some(doc),
        ..Default::default()
    }))
}
#[test]
fn document_leaving_a_target_does_not_expose_the_new_version() {
    let mut view = Snapshot { current: true, filtered: true, ..Default::default() };
    let mut event = write(2);
    let Some(Response::DocumentChange(ref mut change)) = event.response_type else {
        unreachable!()
    };
    change.removed_target_ids = vec![1];
    view.apply(event).unwrap();
    let batch = view.apply(target_change(Change::NoChange, vec![1])).unwrap().unwrap();
    assert_eq!(batch["changes"][0]["operationType"], "remove");
    assert_eq!(batch["changes"][0]["value"], Value::Null);
}

#[test]
fn collection_filter_rejects_unbound_or_non_scalar_operands() {
    let query_filter = |config: &FirestoreWatchConfig, state: &State| {
        super::query_filter(watch_filter(config.filter.as_ref(), field_path)?, state)
    };
    let mut config = FirestoreWatchConfig {
        path: "users".into(),
        filter: Some(json!({"account.owner":"{{owner}}"})),
        include_initial: false,
        resume_after: None,
    };
    assert!(query_filter(&config, &State::new()).is_err());
    for invalid in [Value::Null, json!({"op":"gt"}), json!([1])] {
        assert!(query_filter(&config, &State::from([("owner".into(), invalid)])).is_err());
    }
    assert!(query_filter(&config, &State::from([("owner".into(), json!(1))])).unwrap().is_some());
    for invalid in [json!({}), json!({"a..b":1}), json!({"{{owner}}":1}), json!({"a":null})] {
        config.filter = Some(invalid);
        assert!(query_filter(&config, &State::new()).is_err());
    }
}

#[test]
fn reset_between_change_and_token_replaces_view() {
    for deleted in [false, true] {
        let mut view = Snapshot { include_initial: true, ..Default::default() };
        view.apply(write(1)).unwrap();
        view.apply(target_change(Change::Current, vec![1])).unwrap().unwrap();
        let pending = if deleted {
            message(Response::DocumentDelete(fs::DocumentDelete {
                document: "a".into(),
                ..Default::default()
            }))
        } else {
            write(2)
        };
        view.apply(pending).unwrap();
        for _ in 0..2 {
            view.apply(target_change(Change::Reset, vec![])).unwrap();
            if !deleted {
                view.apply(write(2)).unwrap();
            }
        }
        let out = view.apply(target_change(Change::Current, vec![2])).unwrap().unwrap();
        assert_eq!(out["reset"], true);
        assert_eq!(out["changes"].as_array().unwrap().len(), usize::from(!deleted));
    }
}
#[test]
fn hidden_snapshot_stays_hidden_through_early_reset() {
    let mut view = Snapshot::default();
    view.apply(write(1)).unwrap();
    view.apply(target_change(Change::Reset, vec![])).unwrap();
    assert!(view.members.is_empty());
    let mut other = write(2);
    let Some(Response::DocumentChange(ref mut change)) = other.response_type else {
        unreachable!()
    };
    change.document.as_mut().unwrap().name = "b".into();
    view.apply(other).unwrap();
    assert!(view.apply(target_change(Change::Current, vec![1])).unwrap().is_none());
    assert!(view.members.contains_key("b"));
    view.apply(write(3)).unwrap();
    let batch = view.apply(target_change(Change::NoChange, vec![2])).unwrap().unwrap();
    assert_eq!(batch["changes"].as_array().unwrap().len(), 1);
    assert_eq!(batch["changes"][0]["path"], "a");
}

#[test]
fn suppressed_documents_skip_field_conversion() {
    let mut view = Snapshot::default();
    let mut event = write(1);
    let Some(Response::DocumentChange(ref mut change)) = event.response_type else {
        unreachable!()
    };
    change.document.as_mut().unwrap().fields.insert("ignored".into(), fs::Value::default());
    view.apply(event.clone()).unwrap();
    view.apply(target_change(Change::Current, vec![1])).unwrap();
    view.apply(target_change(Change::Reset, vec![])).unwrap();
    view.apply(event.clone()).unwrap();
    assert!(view.apply(target_change(Change::Current, vec![2])).unwrap().is_none());
    assert_eq!(view.apply(event), Err(FAILED));
}

#[test]
fn empty_rebuild_completes_once() {
    let mut view = Snapshot { include_initial: true, ..Default::default() };
    let batch = view.apply(target_change(Change::Current, vec![1])).unwrap().unwrap();
    assert_eq!(batch["changes"], json!([]));
    assert!(view.apply(target_change(Change::NoChange, vec![2])).unwrap().is_none());
}
#[test]
fn resumed_filter_requires_rebuild() {
    let mut view = Snapshot { resumed: true, ..Default::default() };
    assert_eq!(
        view.apply(message(Response::Filter(fs::ExistenceFilter {
            count: 2,
            ..Default::default()
        }))),
        Err(RESET)
    );
}
#[test]
fn https_channel_has_a_tls_provider() {
    Endpoint::from_static("https://localhost")
        .tls_config(ClientTlsConfig::new().with_native_roots())
        .unwrap();
}
