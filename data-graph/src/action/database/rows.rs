//! Incremental row and envelope accounting shared by query drivers.
use super::{
    DbResult,
    limits::{MAX_BYTES, MAX_ROWS, TOO_LARGE, encoded_size},
};

use serde_json::Value;

#[derive(Default)]
pub(super) struct Rows {
    values: Vec<Value>,
    bytes: usize,
}
impl Rows {
    /// Check capacity before converting the next driver row to JSON.
    pub(super) fn push(&mut self, convert: impl FnOnce(usize) -> DbResult<Value>) -> DbResult<()> {
        if self.values.len() >= MAX_ROWS {
            return Err(TOO_LARGE);
        }
        let row = convert(MAX_BYTES - self.bytes)?;
        let bytes = self.bytes + encoded_size(&row)? + usize::from(!self.values.is_empty());
        if bytes > MAX_BYTES {
            return Err(TOO_LARGE);
        }
        self.bytes = bytes;
        self.values.push(row);
        Ok(())
    }
    pub(super) fn finish(self, mut metadata: Value) -> DbResult<Value> {
        metadata["rowCount"] = self.values.len().into();
        metadata["rows"] = Value::Array(Vec::new());
        if encoded_size(&metadata)? + self.bytes > MAX_BYTES {
            return Err(TOO_LARGE);
        }
        metadata["rows"] = Value::Array(self.values);
        Ok(metadata)
    }
}

#[test]
fn overflow_never_converts_the_extra_row() {
    let mut rows = Rows::default();
    for _ in 0..MAX_ROWS {
        rows.push(|_| Ok(Value::Null)).unwrap();
    }
    assert_eq!(rows.push(|_| panic!("unexpected extra row conversion")), Err(TOO_LARGE));
    assert_eq!(rows.finish(serde_json::json!({})).unwrap()["rowCount"], MAX_ROWS);
}
