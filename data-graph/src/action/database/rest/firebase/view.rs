//! A filtered SSE write can include a departing child's new contents.
//! Apply the entire write before exposing any part of it to this listener.
use super::{
    DbResult, Frame, INVALID, MAX_BYTES, MAX_DEPTH, MAX_ROWS, Map, TOO_LARGE, Update, Value,
    check_root_size, encoded_size, valid_path,
};
use std::collections::BTreeMap;

#[derive(Default, PartialEq)]
struct Row {
    value: Value,
    // Key, colon, encoded value and comma. Zero means a previously absent child.
    bytes: usize,
}

pub(super) struct View {
    field: String,
    expected: Value,
    rows: BTreeMap<String, Row>,
    bytes: usize,
}

fn entry_size(key: &str, value: &Value) -> DbResult<usize> {
    Ok(encoded_size(key)? + 2 + encoded_size(value)?)
}

// An object with n entries has n-1 commas and two braces.
fn object_size(entries: usize) -> usize {
    if entries == 0 { 4 } else { entries + 1 } // Empty RTDB snapshots are null.
}

fn index(key: &str) -> Option<usize> {
    if key.starts_with('+') || (key.starts_with('0') && key.len() != 1) {
        return None;
    }
    key.parse().ok()
}

impl View {
    pub(super) fn new(field: String, expected: Value) -> Self {
        Self { field, expected, rows: BTreeMap::new(), bytes: 0 }
    }

    fn matches(&self, key: &str, row: &Value) -> bool {
        if row.is_null() {
            return false;
        }
        let value = match self.field.as_str() {
            "$key" => return self.expected == key,
            "$value" => row,
            field => {
                let Some(value) = field.split('/').try_fold(row, |node, k| match node {
                    Value::Array(a) => a.get(index(k)?),
                    _ => node.get(k),
                }) else {
                    return false;
                };
                value
            }
        };
        value == &self.expected
            || ((value.is_f64() || self.expected.is_f64())
                && value.as_f64() == self.expected.as_f64())
    }

    fn snapshot(&mut self, data: Value, initial: bool, emit: bool) -> DbResult<Option<Frame>> {
        let mut next = BTreeMap::new();
        let mut bytes = 0;
        let mut accept = |key: String, value: Value| -> DbResult<()> {
            if !self.matches(&key, &value) {
                return Ok(());
            }
            if next.len() == MAX_ROWS {
                return Err(TOO_LARGE);
            }
            let size = entry_size(&key, &value)?;
            bytes += size;
            check_root_size("put", initial, object_size(bytes))?;
            next.insert(key, Row { value, bytes: size });
            Ok(())
        };
        match data {
            Value::Object(rows) => {
                for (key, value) in rows {
                    accept(key, value)?;
                }
            }
            Value::Array(rows) => {
                for (i, value) in rows.into_iter().enumerate() {
                    if !value.is_null() {
                        accept(i.to_string(), value)?;
                    }
                }
            }
            _ => (),
        }
        if !initial && self.rows == next {
            return Ok(None);
        }
        self.rows = next;
        self.bytes = bytes;
        if !emit {
            return Ok(None);
        }
        let data = if self.rows.is_empty() {
            Value::Null
        } else {
            Value::Object(self.rows.iter().map(|(k, r)| (k.clone(), r.value.clone())).collect())
        };
        Ok(Some(("put", Update { path: "/".into(), data })))
    }

    pub(super) fn apply(
        &mut self,
        op: &'static str,
        update: Update,
        initial: bool,
        emit: bool,
    ) -> DbResult<Option<Frame>> {
        let prefix = update.path.strip_prefix('/').ok_or(INVALID)?;
        if op == "put" && prefix.is_empty() {
            return self.snapshot(update.data, initial, emit);
        }

        // Move touched rows out of the view. All old sizes are deducted before
        // adding replacements so a patch can swap members at the limit.
        let mut changes = BTreeMap::<String, (Row, bool)>::new();
        let mut apply = |path: &str, edit| {
            let (key, rest) = path.split_once('/').unwrap_or((path, ""));
            if let Some((row, prune)) = changes.get_mut(key) {
                write(&mut row.value, rest, edit, prune);
                return;
            }
            let mut row = self.rows.remove(key).unwrap_or_default();
            let mut prune = false;
            if write(&mut row.value, rest, edit, &mut prune) {
                self.bytes -= row.bytes;
                changes.insert(key.into(), (row, prune));
            } else if row.bytes != 0 {
                self.rows.insert(key.into(), row);
            }
        };
        if op == "put" {
            apply(prefix, Edit::Put(update.data));
        } else {
            let Value::Object(fields) = update.data else { return Err(INVALID) };
            if prefix.is_empty() {
                for (path, data) in fields {
                    if !valid_path(&path, MAX_DEPTH) {
                        return Err(INVALID);
                    }
                    apply(&path, Edit::Put(data));
                }
            } else {
                let depth = prefix.split('/').count();
                if depth >= MAX_DEPTH || fields.keys().any(|k| !valid_path(k, MAX_DEPTH - depth)) {
                    return Err(INVALID);
                }
                apply(prefix, Edit::Patch(fields));
            }
        }
        let mut result = Map::new();
        let mut output_bytes = 0;
        for (key, (mut row, prune)) in changes {
            if prune {
                prune_arrays(&mut row.value);
            }
            if self.matches(&key, &row.value) {
                row.bytes = entry_size(&key, &row.value)?;
                self.bytes += row.bytes;
                if self.bytes + 1 > MAX_BYTES || self.rows.len() >= MAX_ROWS {
                    return Err(TOO_LARGE);
                }
                output_bytes += row.bytes;
                check_root_size("patch", false, object_size(output_bytes))?;
                result.insert(key.clone(), row.value.clone());
                self.rows.insert(key, row);
            } else if row.bytes != 0 {
                output_bytes += entry_size(&key, &Value::Null)?;
                check_root_size("patch", false, object_size(output_bytes))?;
                result.insert(key, Value::Null);
            }
        }
        if result.is_empty() {
            return Ok(None);
        }
        Ok(Some(("patch", Update { path: "/".into(), data: Value::Object(result) })))
    }
}

enum Edit {
    Put(Value),
    Patch(Map<String, Value>),
}

// Descend through the common prefix once. Compare at the changed leaf, so
// writing an identical scalar does not copy or serialize its containing row.
fn write(target: &mut Value, path: &str, edit: Edit, prune: &mut bool) -> bool {
    if path.is_empty() {
        return match edit {
            Edit::Put(data) if *target == data => false,
            Edit::Put(data) => {
                *target = data;
                true
            }
            Edit::Patch(fields) => {
                let mut changed = false;
                for (key, data) in fields {
                    changed |= write(target, &key, Edit::Put(data), prune);
                }
                changed
            }
        };
    }
    let (key, rest) = path.split_once('/').unwrap_or((path, ""));
    if let Value::Array(items) = target {
        // Arrays are integer-keyed RTDB objects. Keep sparse indices stable.
        if let Some(i) = index(key).filter(|&i| i < items.len()) {
            let changed = write(&mut items[i], rest, edit, prune);
            *prune |= changed && items[i].is_null();
            return changed;
        }
        let mut child = Value::Null;
        if !write(&mut child, rest, edit, prune) || child.is_null() {
            return false;
        }
        let mut map: Map<_, _> = std::mem::take(items)
            .into_iter()
            .enumerate()
            .filter(|(_, v)| !v.is_null())
            .map(|(i, v)| (i.to_string(), v))
            .collect();
        map.insert(key.into(), child);
        *target = Value::Object(map);
        return true;
    }
    if let Value::Object(map) = target {
        let child = map.entry(key).or_insert(Value::Null);
        let changed = write(child, rest, edit, prune);
        if child.is_null() {
            map.remove(key);
            if map.is_empty() {
                *target = Value::Null;
            }
        }
        return changed;
    }
    let mut child = Value::Null;
    if !write(&mut child, rest, edit, prune) || child.is_null() {
        return false;
    }
    let mut map = Map::new();
    map.insert(key.into(), child);
    *target = Value::Object(map);
    true
}

// RTDB removes empty branches. A multi-location write can delete thousands
// of sparse indices, so collapse them once after the entire row is updated.
fn prune_arrays(value: &mut Value) -> bool {
    let empty = match value {
        Value::Array(items) => {
            let mut empty = true;
            for child in items {
                prune_arrays(child);
                empty &= child.is_null();
            }
            empty
        }
        Value::Object(fields) => {
            fields.retain(|_, child| !prune_arrays(child));
            fields.is_empty()
        }
        _ => false,
    };
    if empty {
        *value = Value::Null;
    }
    empty
}
