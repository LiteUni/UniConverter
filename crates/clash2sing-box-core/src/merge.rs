//! Recursive object merging and null omission helpers.

use std::mem;

use serde_json::{Map, Value};

/// Deep-merges two JSON values, preserving object key order and concatenating arrays.
///
/// For mismatched types or scalars, `overlay` replaces `base`.
#[must_use]
pub fn merge_values(base: Value, overlay: Value) -> Value {
    match (base, overlay) {
        (Value::Object(mut base_map), Value::Object(overlay_map)) => {
            for (key, value) in overlay_map {
                if let Some(existing) = base_map.get_mut(&key) {
                    let prev = mem::replace(existing, Value::Null);
                    *existing = merge_values(prev, value);
                } else {
                    base_map.insert(key, value);
                }
            }
            Value::Object(base_map)
        }
        (Value::Array(mut base_arr), Value::Array(overlay_arr)) => {
            base_arr.extend(overlay_arr);
            Value::Array(base_arr)
        }
        (_, next) => next,
    }
}

/// Deep-merges zero or more JSON objects in order, returning an empty object when none are given.
#[must_use]
pub fn merge_objects(objects: impl IntoIterator<Item = Map<String, Value>>) -> Map<String, Value> {
    let mut acc = Map::new();
    for object in objects {
        match merge_values(Value::Object(acc), Value::Object(object)) {
            Value::Object(merged) => acc = merged,
            _ => unreachable!("merging two objects always yields an object"),
        }
    }
    acc
}

/// Recursively drops object entries whose value is [`Value::Null`].
///
/// Array items are transformed in place without filtering nulls out of the array itself.
#[must_use]
pub fn omit_nulls(value: Value) -> Value {
    match value {
        Value::Object(map) => {
            let filtered = map
                .into_iter()
                .filter(|(_, item)| !item.is_null())
                .map(|(key, item)| (key, omit_nulls(item)))
                .collect();
            Value::Object(filtered)
        }
        Value::Array(items) => Value::Array(items.into_iter().map(omit_nulls).collect()),
        other => other,
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn map(value: Value) -> Map<String, Value> {
        match value {
            Value::Object(map) => map,
            other => panic!("expected object, got {other}"),
        }
    }

    #[test]
    fn returns_empty_object_when_given_nothing() {
        assert_eq!(merge_objects([]), Map::new());
        assert_eq!(merge_objects([map(json!({})), map(json!({}))]), Map::new());
    }

    #[test]
    fn merges_nested_objects_preserving_order() {
        let merged = merge_objects([
            map(json!({ "a": { "x": 1 }, "b": 1 })),
            map(json!({ "a": { "y": 2 }, "c": 3 })),
        ]);
        let keys: Vec<&str> = merged.keys().map(String::as_str).collect();
        assert_eq!(keys, vec!["a", "b", "c"]);
        assert_eq!(
            Value::Object(merged),
            json!({ "a": { "x": 1, "y": 2 }, "b": 1, "c": 3 })
        );
    }

    #[test]
    fn concatenates_arrays_and_overrides_scalars() {
        let merged = merge_objects([
            map(json!({ "arr": [1], "scalar": 1 })),
            map(json!({ "arr": [2], "scalar": 2 })),
        ]);
        assert_eq!(Value::Object(merged), json!({ "arr": [1, 2], "scalar": 2 }));
    }

    #[test]
    fn omits_null_object_keys_recursively() {
        let cleaned = omit_nulls(json!({
            "a": 1,
            "b": null,
            "nested": { "c": "ok", "d": null },
            "arr": [null, { "e": null, "f": true }],
        }));
        assert_eq!(
            cleaned,
            json!({
                "a": 1,
                "nested": { "c": "ok" },
                "arr": [null, { "f": true }],
            })
        );
    }
}
