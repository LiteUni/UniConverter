//! Input document classification into Clash and sing-box configurations.

use serde_json::{Map, Value};
use thiserror::Error;

/// Top-level keys that identify a document as a sing-box configuration.
pub const SINGBOX_CONFIG_KEYS: &[&str] =
    &["log", "dns", "inbounds", "outbounds", "endpoints", "route"];

/// A parsed input document tagged with its origin path or URL.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InputDocument {
    /// Source file path or URL reported in error messages.
    pub source: String,
    /// Parsed JSON or YAML document value.
    pub value: Value,
}

/// Input documents partitioned into Clash and sing-box objects.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ClassifiedInputs {
    /// Documents carrying a `proxies` array.
    pub clash: Vec<Map<String, Value>>,
    /// Documents carrying at least one top-level sing-box section key.
    pub singbox: Vec<Map<String, Value>>,
}

/// Error returned when a document matches neither Clash nor sing-box.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum ClassifyError {
    /// The document has neither a Clash `proxies` array nor any sing-box section key.
    #[error("{origin} is neither a Clash config (needs \"proxies\") nor a sing-box config")]
    Unrecognized {
        /// Origin path or URL of the unrecognized document.
        origin: String,
    },
}

/// Partitions each input document into a Clash or sing-box configuration.
///
/// # Errors
///
/// Returns [`ClassifyError::Unrecognized`] instead of silently treating an unknown document as
/// an empty Clash configuration.
pub fn classify_inputs(
    documents: impl IntoIterator<Item = InputDocument>,
) -> Result<ClassifiedInputs, ClassifyError> {
    let mut classified = ClassifiedInputs::default();

    for doc in documents {
        if let Value::Object(map) = doc.value {
            if map.get("proxies").is_some_and(Value::is_array) {
                classified.clash.push(map);
                continue;
            }
            if SINGBOX_CONFIG_KEYS.iter().any(|key| map.contains_key(*key)) {
                classified.singbox.push(map);
                continue;
            }
        }
        return Err(ClassifyError::Unrecognized { origin: doc.source });
    }

    Ok(classified)
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn routes_proxies_array_to_clash() {
        let doc = InputDocument {
            source: "a.yaml".to_owned(),
            value: json!({ "proxies": [] }),
        };
        let result = classify_inputs([doc]).unwrap();
        assert_eq!(result.clash.len(), 1);
        assert_eq!(result.singbox, Vec::<Map<String, Value>>::new());
    }

    #[test]
    fn routes_singbox_sections_to_singbox() {
        for key in SINGBOX_CONFIG_KEYS {
            let doc = InputDocument {
                source: "a.json".to_owned(),
                value: json!({ (*key): {} }),
            };
            let result = classify_inputs([doc]).unwrap();
            assert_eq!(result.clash, Vec::<Map<String, Value>>::new());
            assert_eq!(result.singbox.len(), 1);
        }
    }

    #[test]
    fn rejects_unrecognized_document() {
        let doc = InputDocument {
            source: "mystery.yaml".to_owned(),
            value: json!({ "something": 1 }),
        };
        let err = classify_inputs([doc]).unwrap_err();
        assert_eq!(
            err.to_string(),
            "mystery.yaml is neither a Clash config (needs \"proxies\") nor a sing-box config"
        );
    }
}
