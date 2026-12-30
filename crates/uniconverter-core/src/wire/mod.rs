//! Wire-format parsing, schema shapes, Base64 utilities, and deterministic YAML emission.

pub mod base64_text;
pub mod helpers;
pub mod json;
pub mod schema_shape;
pub mod yaml;
pub mod yaml_emit;

pub use self::base64_text::{Base64Error, MAX_BASE64_OUTPUT_BYTES};
pub use self::helpers::FieldError;
pub use self::schema_shape::FieldShape;
pub use self::yaml::{YamlError, parse_document, parse_yaml, parse_yaml_with_shape};
pub use self::yaml_emit::emit_yaml;
