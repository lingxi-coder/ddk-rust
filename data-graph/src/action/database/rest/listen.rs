//! One Firestore target per gRPC stream. Return complete change batches so a
//! persisted resume token never skips the other writes of the same snapshot.
use super::{
    DatabaseRegistry, DbResult, MAX_BYTES, MAX_ROWS, State, TOO_LARGE, Value, json, path, resolve,
};
use crate::action::database::{
    DatabaseStream, encoded_size,
    params::{resolve_watch_filter, watch_filter},
};
use base64::{Engine, engine::general_purpose::STANDARD};
use data_graph_actions::FirestoreWatchConfig;
use fs::{
    listen_response::ResponseType as Response,
    target::{ResumeType, TargetType},
    target_change::TargetChangeType as Change,
    value::ValueType as Field,
};
use futures::StreamExt;
use gcloud_sdk::{
    google::firestore::v1 as fs,
    tonic::{
        Request,
        transport::{ClientTlsConfig, Endpoint},
    },
};
use std::collections::HashMap;

const INVALID: &str = "invalid Firestore listen target or resume token";
const FAILED: &str = "Firestore listen failed";
const RESET: &str = "Firestore target reset; restart with an initial snapshot";

fn failure(code: tonic::Code) -> &'static str {
    use tonic::Code::*;
    match code {
        Unauthenticated | PermissionDenied => "Firestore listen access denied; check credentials",
        ResourceExhausted => "Firestore listen quota exhausted; back off",
        FailedPrecondition | InvalidArgument | OutOfRange => {
            "Firestore listen invalid target or cursor; check request"
        }
        DeadlineExceeded | Unavailable | Aborted => {
            "Firestore listen interrupted; reconnect with backoff"
        }
        _ => FAILED,
    }
}
fn decode(fields: HashMap<String, fs::Value>) -> DbResult<Value> {
    fields
        .into_iter()
        .map(|(k, v)| Ok((k, field(v)?)))
        .collect::<DbResult<serde_json::Map<_, _>>>()
        .map(Value::Object)
}
fn field(value: fs::Value) -> DbResult<Value> {
    Ok(match value.value_type.ok_or(FAILED)? {
        Field::NullValue(_) => Value::Null,
        Field::IntegerValue(n) => json!(n),
        Field::BooleanValue(b) => json!(b),
        Field::DoubleValue(n) => json!(n),
        Field::StringValue(s) | Field::ReferenceValue(s) => json!(s),
        Field::BytesValue(b) => json!(STANDARD.encode(b)),
        Field::TimestampValue(ts) => json!(ts.to_string()),
        Field::GeoPointValue(p) => json!({"latitude":p.latitude,"longitude":p.longitude}),
        Field::ArrayValue(a) => a.values.into_iter().map(field).collect::<DbResult<Value>>()?,
        Field::MapValue(m) => decode(m.fields)?,
        _ => return Err("unsupported Firestore value"),
    })
}

fn field_path(name: &str) -> bool {
    name.split('.').all(|part| {
        super::identifier(part) && !part.as_bytes()[0].is_ascii_digit() && part != "__name__"
    })
}

fn query_filter(
    c: &FirestoreWatchConfig,
    state: &State,
) -> DbResult<Option<fs::structured_query::Filter>> {
    use fs::structured_query::{self as q, filter::FilterType};
    let fields = resolve_watch_filter(c.filter.as_ref(), field_path, state)?;
    let mut filters = Vec::with_capacity(fields.len());
    for (field_path, v) in fields {
        let value = match v {
            Value::String(s) => Field::StringValue(s),
            Value::Bool(b) => Field::BooleanValue(b),
            Value::Number(n) if n.is_i64() => Field::IntegerValue(n.as_i64().ok_or(INVALID)?),
            Value::Number(n) if n.is_f64() => Field::DoubleValue(n.as_f64().ok_or(INVALID)?),
            _ => return Err(INVALID),
        };
        filters.push(q::Filter {
            filter_type: Some(FilterType::FieldFilter(q::FieldFilter {
                field: Some(q::FieldReference { field_path }),
                op: q::field_filter::Operator::Equal as i32,
                value: Some(fs::Value { value_type: Some(value) }),
            })),
        });
    }
    if filters.len() < 2 {
        return Ok(filters.pop());
    }
    Ok(Some(q::Filter {
        filter_type: Some(FilterType::CompositeFilter(q::CompositeFilter {
            op: q::composite_filter::Operator::And as i32,
            filters,
        })),
    }))
}

fn target(root: &str, c: &FirestoreWatchConfig, state: &State) -> DbResult<TargetType> {
    let mut segments = path(&c.path)?;
    if segments.len() % 2 == 0 {
        return Ok(TargetType::Documents(fs::target::DocumentsTarget {
            documents: vec![format!("{root}/{}", segments.join("/"))],
        }));
    }
    let name = segments.pop().ok_or(INVALID)?;
    let parent = if segments.is_empty() {
        root.to_string()
    } else {
        format!("{root}/{}", segments.join("/"))
    };
    let query = fs::StructuredQuery {
        r#where: query_filter(c, state)?,
        from: vec![fs::structured_query::CollectionSelector {
            collection_id: name.into(),
            all_descendants: false,
        }],
        ..Default::default()
    };
    Ok(TargetType::Query(fs::target::QueryTarget {
        parent,
        query_type: Some(fs::target::query_target::QueryType::StructuredQuery(query)),
    }))
}

impl DatabaseRegistry {
    pub(crate) fn validate_firestore_watch(
        &self,
        name: &str,
        c: &FirestoreWatchConfig,
    ) -> DbResult<()> {
        let ep = self
            .resources
            .peek::<super::Endpoint>(name)
            .filter(|e| e.kind == "firestore")
            .ok_or("unknown Firestore service")?;
        let parts = path(ep.url.path())?;
        if !matches!(parts.as_slice(), ["v1", "projects", _, "databases", _, "documents"]) {
            return Err(INVALID);
        }
        let segments = path(&c.path)?;
        if c.filter.is_some() && segments.len() % 2 == 0 {
            return Err("Firestore filters require a collection target");
        }
        watch_filter(c.filter.as_ref(), field_path)?;
        Ok(())
    }

    /// Listen to a collection or document. Each item represents a consistent batch.
    pub async fn watch_firestore(
        &self,
        name: &str,
        c: &FirestoreWatchConfig,
        state: &State,
    ) -> DbResult<DatabaseStream> {
        self.start_subscription(
            self.open_firestore(name, c, state),
            "Firestore subscription timed out",
        )
        .await
    }

    async fn open_firestore(
        &self,
        name: &str,
        c: &FirestoreWatchConfig,
        state: &State,
    ) -> DbResult<DatabaseStream> {
        self.validate_firestore_watch(name, c)?;
        let ep = self.resources.get::<super::Endpoint>(name).map_err(|_| FAILED)?;
        let root = ep.url.path().trim_matches('/').strip_prefix("v1/").ok_or(INVALID)?;
        let database = root.strip_suffix("/documents").ok_or(INVALID)?;
        let resume = c
            .resume_after
            .as_ref()
            .map(|v| resolve(v, state))
            .transpose()?
            .filter(|v| !v.is_null());
        let resumed = resume.is_some();
        let resume_type = if let Some(v) = resume {
            let bytes = STANDARD.decode(v.as_str().ok_or(INVALID)?).map_err(|_| INVALID)?;
            if bytes.is_empty() {
                return Err(INVALID);
            }
            Some(ResumeType::ResumeToken(bytes))
        } else {
            None
        };
        let target = fs::Target {
            target_id: 1,
            target_type: Some(target(root, c, state)?),
            resume_type,
            ..Default::default()
        };
        let listen = fs::ListenRequest {
            database: database.into(),
            target_change: Some(fs::listen_request::TargetChange::AddTarget(target)),
            ..Default::default()
        };
        let mut request =
            Request::new(futures::stream::iter([listen]).chain(futures::stream::pending()));
        request
            .metadata_mut()
            .insert("google-cloud-resource-prefix", database.parse().map_err(|_| INVALID)?);
        if let Some(token) = &ep.token {
            let mut auth = format!("Bearer {token}")
                .parse::<gcloud_sdk::tonic::metadata::MetadataValue<_>>()
                .map_err(|_| INVALID)?;
            auth.set_sensitive(true);
            request.metadata_mut().insert("authorization", auth);
        }
        let channel = ep
            .channel
            .get_or_try_init(|| async {
                let mut endpoint = Endpoint::from_shared(ep.url.origin().ascii_serialization())
                    .map_err(|_| INVALID)?;
                if ep.url.scheme() == "https" {
                    endpoint = endpoint
                        .tls_config(ClientTlsConfig::new().with_native_roots())
                        .map_err(|_| FAILED)?;
                }
                endpoint.connect().await.map_err(|_| "Firestore connection failed")
            })
            .await?
            .clone();
        let mut stream = fs::firestore_client::FirestoreClient::new(channel)
            .listen(request)
            .await
            .map_err(|e| failure(e.code()))?
            .into_inner();
        let mut snapshot = Snapshot {
            root: format!("{root}/"),
            include_initial: c.include_initial || resumed,
            filtered: c.filter.is_some(),
            resumed,
            ..Default::default()
        };
        // Establish the initial target before returning to the caller. Changes
        // immediately after a successful subscribe must not be filtered as initial.
        let mut first = None;
        while !snapshot.current {
            let msg = stream.message().await.map_err(|e| failure(e.code()))?.ok_or(FAILED)?;
            first = snapshot.apply(msg)?;
        }
        Ok(Box::pin(async_stream::try_stream! {
            if let Some(batch) = first { yield batch; }
            while let Some(msg) = stream.message().await.map_err(|e|failure(e.code()))? {
                if let Some(batch) = snapshot.apply(msg)? { yield batch; }
            }
            Err(FAILED)?;
        }))
    }
}

#[derive(Default)]
struct Snapshot {
    root: String,
    current: bool,
    include_initial: bool,
    filtered: bool,
    resumed: bool,
    replace_snapshot: bool,
    members: HashMap<String, Option<gcloud_sdk::prost_types::Timestamp>>,
    before_reset: Option<HashMap<String, Option<gcloud_sdk::prost_types::Timestamp>>>,
    changes: Vec<Value>,
    size: usize,
}

impl Snapshot {
    fn push(&mut self, op: &str, path: &str, data: Value) -> DbResult<()> {
        let mut item = json!({"operationType":op,"path":path,"id":path.rsplit('/').next()});
        item["value"] = data;
        self.size += encoded_size(&item)? + usize::from(!self.changes.is_empty());
        if self.changes.len() >= MAX_ROWS || self.size > MAX_BYTES {
            return Err(TOO_LARGE);
        }
        self.changes.push(item);
        Ok(())
    }

    fn apply(&mut self, msg: fs::ListenResponse) -> DbResult<Option<Value>> {
        let (op, name, data, version) = match msg.response_type.ok_or(FAILED)? {
            Response::TargetChange(t) => {
                match t.target_change_type() {
                    Change::Remove => {
                        return Err(t
                            .cause
                            .map(|cause| failure(tonic::Code::from_i32(cause.code)))
                            .unwrap_or(FAILED));
                    }
                    Change::Reset => {
                        // Firestore can re-send the whole target on a write.
                        // Compare versions so unchanged documents are not emitted.
                        if self.resumed || !self.changes.is_empty() || self.replace_snapshot {
                            // Members may already include changes that have not been
                            // delivered at a token boundary. Never diff against that state.
                            self.before_reset = None;
                            self.resumed = false;
                            self.replace_snapshot = true;
                            self.members.clear();
                        }
                        if self.before_reset.is_none() {
                            self.before_reset = Some(std::mem::take(&mut self.members));
                        } else {
                            self.members.clear();
                        }
                        self.current = false;
                        self.changes.clear();
                        self.size = 0;
                        return Ok(None);
                    }
                    Change::Current => {
                        self.current = true;
                        if let Some(previous) = self.before_reset.take() {
                            for path in previous.into_keys() {
                                if !self.members.contains_key(&path) {
                                    // A filtered target can lose a member without deleting it.
                                    let op = if self.filtered { "remove" } else { "delete" };
                                    self.push(op, &path, Value::Null)?;
                                }
                            }
                        }
                    }
                    _ => (),
                }
                if self.current
                    && !t.resume_token.is_empty()
                    && (self.replace_snapshot
                        || !self.changes.is_empty()
                        || (self.include_initial && !self.resumed))
                {
                    self.include_initial = false;
                    let mut result = json!({
                        "resumeToken":STANDARD.encode(t.resume_token),
                        "reset":std::mem::take(&mut self.replace_snapshot)
                    });
                    result["changes"] = Value::Array(Vec::new());
                    if encoded_size(&result)? + self.size > MAX_BYTES {
                        return Err(TOO_LARGE);
                    }
                    result["changes"] = Value::Array(std::mem::take(&mut self.changes));
                    self.size = 0;
                    return Ok(Some(result));
                }
                return Ok(None);
            }
            Response::Filter(f) => {
                // A bare resume token carries no local membership to verify.
                if self.resumed || self.members.len() != f.count as usize {
                    return Err(RESET);
                }
                return Ok(None);
            }
            Response::DocumentChange(change) => {
                let doc = change.document.ok_or(FAILED)?;
                // A document that no longer matches can arrive as a change
                // carrying only removed_target_ids. Never emit its new contents.
                if change.removed_target_ids.contains(&1) && !change.target_ids.contains(&1) {
                    ("remove", doc.name, Value::Null, None)
                } else {
                    ("upsert", doc.name, decode(doc.fields)?, doc.update_time)
                }
            }
            Response::DocumentDelete(d) => ("delete", d.document, Value::Null, None),
            Response::DocumentRemove(d) => ("remove", d.document, Value::Null, None),
        };
        let path = name.strip_prefix(&self.root).ok_or(FAILED)?.to_owned();
        if !self.resumed {
            if op == "upsert" {
                self.members.insert(path.clone(), version);
                if self.members.len() > MAX_ROWS {
                    return Err(TOO_LARGE);
                }
                if version.is_some()
                    && self.before_reset.as_ref().and_then(|m| m.get(&path)) == Some(&version)
                {
                    return Ok(None);
                }
            } else {
                self.members.remove(&path);
                if let Some(previous) = &mut self.before_reset {
                    previous.remove(&path);
                }
            }
        }
        if self.current || self.include_initial || self.before_reset.is_some() {
            self.push(op, &path, data)?;
        }
        Ok(None)
    }
}

#[cfg(test)]
mod tests {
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
        assert!(
            query_filter(&config, &State::from([("owner".into(), json!(1))])).unwrap().is_some()
        );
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
}
