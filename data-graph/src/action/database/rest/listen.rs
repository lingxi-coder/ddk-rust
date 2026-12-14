//! One Firestore target per gRPC stream. Return complete change batches so a
//! persisted resume token never skips the other writes of the same snapshot.
use super::{DatabaseRegistry, DbResult, MAX_BYTES, MAX_ROWS, State, TOO_LARGE, Value, json, path};
use crate::action::database::{
    DatabaseStream,
    limits::encoded_size,
    params::{parameter, resolve_watch_filter, watch_filter},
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
        Field::StringValue(s) | Field::ReferenceValue(s) => Value::String(s),
        Field::BytesValue(b) => Value::String(STANDARD.encode(b)),
        Field::TimestampValue(ts) => Value::String(ts.to_string()),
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
    fields: Option<&serde_json::Map<String, Value>>,
    state: &State,
) -> DbResult<Option<fs::structured_query::Filter>> {
    use fs::structured_query::{self as q, filter::FilterType};
    let fields = resolve_watch_filter(fields, state)?;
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

fn target(
    root: &str,
    mut segments: Vec<&str>,
    fields: Option<&serde_json::Map<String, Value>>,
    state: &State,
) -> DbResult<TargetType> {
    if segments.len().is_multiple_of(2) {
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
        r#where: query_filter(fields, state)?,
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

pub(crate) struct Target<'a> {
    segments: Vec<&'a str>,
    fields: Option<&'a serde_json::Map<String, Value>>,
}

impl DatabaseRegistry {
    pub(crate) fn validate_firestore_watch<'a>(
        &self,
        name: &str,
        c: &'a FirestoreWatchConfig,
    ) -> DbResult<Target<'a>> {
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
        if c.filter.is_some() && segments.len().is_multiple_of(2) {
            return Err("Firestore filters require a collection target");
        }
        Ok(Target { segments, fields: watch_filter(c.filter.as_ref(), field_path)? })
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
        let spec = self.validate_firestore_watch(name, c)?;
        let ep = self.resources.get::<super::Endpoint>(name).map_err(|_| FAILED)?;
        let root = ep.url.path().trim_matches('/').strip_prefix("v1/").ok_or(INVALID)?;
        let database = root.strip_suffix("/documents").ok_or(INVALID)?;
        let resume = c
            .resume_after
            .as_ref()
            .map(|v| parameter(v, state))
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
            target_type: Some(target(root, spec.segments, spec.fields, state)?),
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
        let changes = futures::stream::try_unfold(
            (stream, snapshot),
            |(mut stream, mut snapshot)| async move {
                loop {
                    let msg =
                        stream.message().await.map_err(|e| failure(e.code()))?.ok_or(FAILED)?;
                    if let Some(batch) = snapshot.apply(msg)? {
                        return Ok(Some((batch, (stream, snapshot))));
                    }
                }
            },
        );
        Ok(Box::pin(futures::stream::iter(first.map(Ok)).chain(changes)))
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
        let (op, name, fields, version) = match msg.response_type.ok_or(FAILED)? {
            Response::TargetChange(t) => {
                match t.target_change_type() {
                    Change::Remove => {
                        return Err(t
                            .cause
                            .map(|cause| failure(tonic::Code::from_i32(cause.code)))
                            .unwrap_or(FAILED));
                    }
                    Change::Reset => {
                        // Before the first CURRENT, a hidden baseline has never been
                        // visible. Rebuild it silently without diffing partial data.
                        if !self.current
                            && !self.include_initial
                            && !self.resumed
                            && !self.replace_snapshot
                            && self.before_reset.is_none()
                        {
                            self.members.clear();
                            return Ok(None);
                        }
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
                    ("remove", doc.name, None, None)
                } else {
                    ("upsert", doc.name, Some(doc.fields), doc.update_time)
                }
            }
            Response::DocumentDelete(d) => ("delete", d.document, None, None),
            Response::DocumentRemove(d) => ("remove", d.document, None, None),
        };
        let path = name.strip_prefix(&self.root).ok_or(FAILED)?;
        if !self.resumed {
            if op == "upsert" {
                self.members.insert(path.to_owned(), version);
                if self.members.len() > MAX_ROWS {
                    return Err(TOO_LARGE);
                }
                if version.is_some()
                    && self.before_reset.as_ref().and_then(|m| m.get(path)) == Some(&version)
                {
                    return Ok(None);
                }
            } else {
                self.members.remove(path);
                if let Some(previous) = &mut self.before_reset {
                    previous.remove(path);
                }
            }
        }
        if self.current || self.include_initial || self.before_reset.is_some() {
            if self.changes.len() >= MAX_ROWS {
                return Err(TOO_LARGE);
            }
            let data = fields.map(decode).transpose()?.unwrap_or(Value::Null);
            self.push(op, path, data)?;
        }
        Ok(None)
    }
}

#[cfg(test)]
mod tests;
