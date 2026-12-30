//! Budget-bounded JSON deserialization enforcing the same node and depth limits as YAML.

use std::fmt;

use serde::de::{self, DeserializeSeed, MapAccess, SeqAccess, Visitor};
use serde_json::{Map, Number, Value};

use crate::wire::yaml::{MAX_NESTING_DEPTH, MAX_NODES, YamlError};

/// Parses a JSON document using the workspace's default node and nesting-depth bounds.
///
/// # Errors
///
/// Returns [`YamlError`] when JSON syntax is invalid or resource bounds are exceeded.
pub fn parse_json(content: &str) -> Result<Value, YamlError> {
    match parse_json_bounded(content, MAX_NODES, MAX_NESTING_DEPTH) {
        Ok(value) => Ok(value),
        Err(JsonParseError::LimitExceeded(err)) => Err(err),
        Err(JsonParseError::Syntax) => Err(YamlError::new("invalid JSON syntax")),
    }
}

pub(crate) fn parse_json_bounded(
    content: &str,
    max_nodes: usize,
    max_depth: usize,
) -> Result<Value, JsonParseError> {
    let mut deserializer = serde_json::Deserializer::from_str(content);
    let mut budget = JsonBudget {
        remaining_nodes: max_nodes,
        max_depth,
        limit_error: None,
    };
    let value = ValueSeed {
        budget: &mut budget,
        depth: 0,
    }
    .deserialize(&mut deserializer)
    .map_err(|_err| {
        budget
            .limit_error
            .take()
            .map_or(JsonParseError::Syntax, |limit_msg| {
                JsonParseError::LimitExceeded(YamlError::new(limit_msg))
            })
    })?;
    deserializer.end().map_err(|_err| JsonParseError::Syntax)?;
    Ok(value)
}

pub(crate) enum JsonParseError {
    Syntax,
    LimitExceeded(YamlError),
}

struct JsonBudget {
    remaining_nodes: usize,
    max_depth: usize,
    limit_error: Option<&'static str>,
}

impl JsonBudget {
    fn spend_node<E: de::Error>(&mut self) -> Result<(), E> {
        if self.remaining_nodes == 0 {
            self.limit_error = Some("JSON node count limit exceeded");
            return Err(E::custom("JSON node count limit exceeded"));
        }
        self.remaining_nodes -= 1;
        Ok(())
    }

    fn check_depth<E: de::Error>(&mut self, depth: usize) -> Result<(), E> {
        if depth > self.max_depth {
            self.limit_error = Some("JSON nesting depth limit exceeded");
            return Err(E::custom("JSON nesting depth limit exceeded"));
        }
        Ok(())
    }
}

struct ValueSeed<'a> {
    budget: &'a mut JsonBudget,
    depth: usize,
}

impl<'de> DeserializeSeed<'de> for ValueSeed<'_> {
    type Value = Value;

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: de::Deserializer<'de>,
    {
        self.budget.check_depth(self.depth)?;
        self.budget.spend_node()?;
        deserializer.deserialize_any(ValueVisitor {
            budget: self.budget,
            depth: self.depth,
        })
    }
}

struct ValueVisitor<'a> {
    budget: &'a mut JsonBudget,
    depth: usize,
}

impl<'de> Visitor<'de> for ValueVisitor<'_> {
    type Value = Value;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("any valid JSON value")
    }

    fn visit_bool<E>(self, v: bool) -> Result<Self::Value, E> {
        Ok(Value::Bool(v))
    }

    fn visit_i64<E>(self, v: i64) -> Result<Self::Value, E> {
        Ok(Value::Number(v.into()))
    }

    fn visit_u64<E>(self, v: u64) -> Result<Self::Value, E> {
        Ok(Value::Number(v.into()))
    }

    fn visit_f64<E: de::Error>(self, v: f64) -> Result<Self::Value, E> {
        Number::from_f64(v)
            .map(Value::Number)
            .ok_or_else(|| E::custom("non-finite JSON number"))
    }

    fn visit_str<E>(self, v: &str) -> Result<Self::Value, E> {
        Ok(Value::String(v.to_owned()))
    }

    fn visit_string<E>(self, v: String) -> Result<Self::Value, E> {
        Ok(Value::String(v))
    }

    fn visit_unit<E>(self) -> Result<Self::Value, E> {
        Ok(Value::Null)
    }

    fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
    where
        A: SeqAccess<'de>,
    {
        let mut items = Vec::new();
        while let Some(elem) = seq.next_element_seed(ValueSeed {
            budget: self.budget,
            depth: self.depth + 1,
        })? {
            items.push(elem);
        }
        Ok(Value::Array(items))
    }

    fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
    where
        A: MapAccess<'de>,
    {
        let mut out = Map::new();
        while let Some(key) = map.next_key::<String>()? {
            let value = map.next_value_seed(ValueSeed {
                budget: self.budget,
                depth: self.depth + 1,
            })?;
            out.insert(key, value);
        }
        Ok(Value::Object(out))
    }
}
