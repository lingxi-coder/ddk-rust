use super::{
    DatabaseRegistry, DatabaseStream, DbResult,
    limits::{MAX_ROWS, checked},
    params::substitute,
    rows::Rows,
};
use crate::state::State;
use data_graph_actions::{DatabaseType, MongoConfig, MongoWatchConfig};
use futures::{TryStreamExt, stream};
use mongodb::{
    Database,
    bson::{self, Document},
    change_stream::event::ResumeToken,
    options::FullDocumentType,
};
use serde_json::{Value, json};

// Only the fixed workflow may introduce MongoDB operators.
fn literal(v: &Value) -> bool {
    match v {
        Value::Object(o) => o.iter().all(|(key, value)| !key.starts_with('$') && literal(value)),
        Value::Array(a) => a.iter().all(literal),
        _ => true,
    }
}

#[test]
fn nested_state_cannot_add_a_query_operator() {
    let state = State::from([("name".into(), json!([{"$ne":null}]))]);
    assert!(substitute(&json!({"name":"{{name}}"}), &state, literal).is_err());
    assert!(substitute(&json!({"age":{"$gt":3}}), &state, literal).is_ok());
}

fn failed<T>(_: T) -> &'static str {
    "MongoDB operation failed"
}

fn document(v: Option<&Value>, state: &State) -> DbResult<Document> {
    match v {
        Some(v) => bson::to_document(&substitute(v, state, literal)?).map_err(failed),
        None => Ok(Document::new()),
    }
}

pub(super) fn validate(m: &MongoConfig) -> DbResult<()> {
    if m.collection.trim().is_empty() || m.collection.contains("{{") {
        return Err("expected a fixed collection");
    }
    if m.delta_only && m.operation != "watch"
        || m.projection
            .as_ref()
            .is_some_and(|v| !v.is_object() || !matches!(m.operation.as_str(), "find" | "findOne"))
    {
        return Err("invalid MongoDB projection or deltaOnly operation");
    }
    let update = m.update.as_ref().is_some_and(Value::is_object);
    match m.operation.as_str() {
        "find" | "findOne" | "count" | "watch" => (),
        "insertOne" if m.document.as_ref().is_some_and(Value::is_object) => (),
        "updateOne" if update && m.filter.is_some() => (),
        "deleteOne" if m.filter.is_some() => (),
        _ => {
            return Err("invalid MongoDB operation or missing document, filter or update");
        }
    }
    if m.filter.as_ref().is_some_and(|v| !v.is_object()) {
        return Err("expected a filter object");
    }
    Ok(())
}

pub(super) async fn run(db: &Database, m: &MongoConfig, state: &State) -> DbResult<Value> {
    let coll = db.collection::<Document>(&m.collection);
    let doc = |v: Option<&Value>| document(v, state);
    let filter = doc(m.filter.as_ref())?;
    let mut rows = Rows::default();
    match m.operation.as_str() {
        "find" => {
            let mut cursor = coll
                .find(filter)
                .limit((MAX_ROWS + 1) as i64)
                .projection(doc(m.projection.as_deref())?)
                .await
                .map_err(failed)?;
            while let Some(row) = cursor.try_next().await.map_err(failed)? {
                rows.push(|_| serde_json::to_value(row).map_err(failed))?;
            }
        }
        "findOne" => {
            if let Some(row) = coll
                .find_one(filter)
                .projection(doc(m.projection.as_deref())?)
                .await
                .map_err(failed)?
            {
                rows.push(|_| serde_json::to_value(row).map_err(failed))?;
            }
        }
        "count" => return Ok(json!({"value":coll.count_documents(filter).await.map_err(failed)?})),
        "insertOne" => {
            let r = coll.insert_one(doc(m.document.as_ref())?).await.map_err(failed)?;
            return checked(json!({"affectedRows":1,"insertId":r.inserted_id}));
        }
        "updateOne" => {
            let r = coll.update_one(filter, doc(m.update.as_ref())?).await.map_err(failed)?;
            return Ok(json!({"affectedRows":r.modified_count,"matchedRows":r.matched_count}));
        }
        "deleteOne" => {
            let r = coll.delete_one(filter).await.map_err(failed)?;
            return Ok(json!({"affectedRows":r.deleted_count}));
        }
        _ => return Err("unsupported MongoDB operation"),
    }
    rows.finish(json!({}))
}

fn token(v: Value) -> DbResult<ResumeToken> {
    serde_json::from_value(v).map_err(|_| "invalid MongoDB resume token")
}

async fn open(
    db: &Database,
    collection: &str,
    filter: Document,
    resume: Option<Value>,
    delta_only: bool,
) -> DbResult<DatabaseStream> {
    let coll = db.collection::<Document>(collection);
    let mut watch = coll.watch();
    if !delta_only {
        watch = watch.full_document(FullDocumentType::UpdateLookup);
    }
    if !filter.is_empty() {
        watch = watch.pipeline([bson::doc! {"$match":filter}]);
    }
    if let Some(after) = resume {
        watch = watch.resume_after(token(after)?);
    }
    let stream =
        watch.await.map_err(|_| "MongoDB watch failed; check replica set and resume token")?;
    Ok(Box::pin(stream::try_unfold(stream, |mut stream| async move {
        let Some(event) = stream.try_next().await.map_err(failed)? else { return Ok(None) };
        let mut value = serde_json::to_value(event).map_err(failed)?;
        let id =
            value.as_object_mut().and_then(|o| o.remove("_id")).ok_or("missing change token")?;
        value["resumeToken"] = id;
        Ok(Some((checked(value)?, stream)))
    })))
}

impl DatabaseRegistry {
    pub(super) fn validate_watch(&self, name: &str, request: &MongoWatchConfig) -> DbResult<()> {
        if !self.matches_driver(name, &DatabaseType::Mongodb) {
            return Err("MongoDB connection is not registered");
        }
        if request.collection.trim().is_empty()
            || request.collection.contains("{{")
            || request.filter.as_ref().is_some_and(|v| !v.is_object())
        {
            return Err("expected a fixed collection and optional change event filter");
        }
        Ok(())
    }

    /// Open a live collection subscription. Dropping the stream stops listening.
    /// Persist each resumeToken only after processing that event.
    pub async fn watch_mongodb(
        &self,
        name: &str,
        request: &MongoWatchConfig,
        state: &State,
    ) -> DbResult<DatabaseStream> {
        self.validate_watch(name, request)?;
        self.start_subscription(
            self.open_mongodb(
                name,
                &request.collection,
                request.filter.as_ref(),
                request.resume_after.as_ref(),
                request.delta_only,
                state,
            ),
            "MongoDB subscription timed out",
        )
        .await
    }

    // The legacy MongoDbNode watch is already validated by validated_entry.
    pub(super) async fn watch_mongo_action(
        &self,
        name: &str,
        request: &MongoConfig,
        state: &State,
    ) -> DbResult<DatabaseStream> {
        self.start_subscription(
            self.open_mongodb(
                name,
                &request.collection,
                request.filter.as_ref(),
                None,
                request.delta_only,
                state,
            ),
            "MongoDB subscription timed out",
        )
        .await
    }

    async fn open_mongodb(
        &self,
        name: &str,
        collection: &str,
        filter: Option<&Value>,
        resume: Option<&Value>,
        delta_only: bool,
        state: &State,
    ) -> DbResult<DatabaseStream> {
        let filter = document(filter, state)?;
        let after =
            resume.map(|v| substitute(v, state, |_| true)).transpose()?.filter(|v| !v.is_null());
        let db = self
            .resources
            .resolve::<Database>(name)
            .await
            .map_err(|_| "database connection failed")?;
        open(&db, collection, filter, after, delta_only).await
    }
}
