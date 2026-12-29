//! Core conversion library for transforming Clash configurations into sing-box configs.

pub mod classify;
pub mod common;
pub mod convert;
pub mod envelope;
pub mod merge;
pub mod options;
pub mod protocols;
pub mod schema_shape;
pub mod yaml;

pub use self::classify::{
    ClassifiedInputs, ClassifyError, InputDocument, SINGBOX_CONFIG_KEYS, classify_inputs,
};
pub use self::convert::{ConvertError, ConvertResult, convert};
pub use self::envelope::{ConvertedProxy, as_chain, as_endpoint, as_outbound, primary_type};
pub use self::merge::{merge_objects, merge_values, omit_nulls};
pub use self::options::{
    DomainResolverOptions, GroupSpec, GroupSpecParseError, Options, OutboundOptions,
    SelectorOptions, SingboxVariant,
};
pub use self::protocols::{ProtocolError, clash_proxy_shape, convert_proxy};
pub use self::schema_shape::FieldShape;
pub use self::yaml::{YamlError, parse_yaml};
