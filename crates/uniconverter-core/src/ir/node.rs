//! Top-level IR document and node container types.

use crate::ir::dial::DialOptions;
use crate::ir::protocol::IrProtocol;

/// Collection of pure proxy outbound nodes with no policy groups or base-config fields.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct IrDocument {
    /// Ordered list of proxy nodes in the document.
    pub nodes: Vec<IrNode>,
}

/// Single named proxy node in the canonical IR.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IrNode {
    /// Unique display name or outbound tag for this node.
    pub tag: String,
    /// Protocol-specific outbound configuration.
    pub protocol: IrProtocol,
    /// Transport-independent dialing options.
    pub dial: DialOptions,
    /// Whether this node exists solely as an internal chain hop (such as a ShadowTLS shell).
    pub auxiliary: bool,
}

impl IrNode {
    /// Creates a non-auxiliary node with default dial options.
    #[must_use]
    pub fn new(tag: impl Into<String>, protocol: IrProtocol) -> Self {
        Self {
            tag: tag.into(),
            protocol,
            dial: DialOptions::default(),
            auxiliary: false,
        }
    }
}
