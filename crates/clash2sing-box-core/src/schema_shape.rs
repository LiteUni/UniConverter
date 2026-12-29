//! Static field-shape descriptors used by YAML parsing to preserve string scalars.

/// Describes which nested positions in a Clash proxy schema accept string values.
#[derive(Debug, Clone, Copy)]
pub enum FieldShape {
    /// A YAML scalar that must remain a string rather than being coerced to a number or boolean.
    String,
    /// A mapping with known named fields and optional inherited field shapes.
    Object {
        /// Fields declared directly on this object shape.
        fields: &'static [(&'static str, Self)],
        /// Base object shapes consulted when a key is not declared in `fields`.
        extends: &'static [&'static Self],
    },
    /// A mapping with arbitrary keys and uniform key/value shapes.
    Record {
        /// Shape for every key in the mapping.
        key: &'static Self,
        /// Shape for every value in the mapping.
        value: &'static Self,
    },
    /// A sequence whose elements follow the inner shape.
    Array(&'static Self),
    /// A union of alternative shapes; accepts strings when any branch does.
    Union(&'static [Self]),
    /// A non-string scalar or opaque field whose YAML typing is preserved as parsed.
    Other,
}

impl FieldShape {
    /// Returns `true` when this shape accepts string scalars directly or via a union branch.
    #[must_use]
    pub fn accepts_string(&self) -> bool {
        match self {
            Self::String => true,
            Self::Union(options) => options.iter().any(Self::accepts_string),
            Self::Object { .. } | Self::Record { .. } | Self::Array(_) | Self::Other => false,
        }
    }

    /// Looks up a named field shape on an object, searching `extends` if not declared directly.
    #[must_use]
    pub fn field(&self, key: &str) -> Option<&'static Self> {
        let Self::Object { fields, extends } = self else {
            return None;
        };
        if let Some((_, shape)) = fields.iter().find(|(name, _)| *name == key) {
            return Some(shape);
        }
        extends.iter().find_map(|base| base.field(key))
    }

    /// Returns the element shape for sequences or unions containing a sequence branch.
    #[must_use]
    pub fn array_element(&self) -> Option<&'static Self> {
        match self {
            Self::Array(element) => Some(element),
            Self::Union(options) => options.iter().find_map(Self::array_element),
            Self::String | Self::Object { .. } | Self::Record { .. } | Self::Other => None,
        }
    }
}

/// String-or-number union shape used by XHTTP range fields.
pub const CLASH_RANGE_SHAPE: FieldShape =
    FieldShape::Union(&[FieldShape::String, FieldShape::Other]);

/// Lenient shape used for proxy identification and unknown proxy types.
pub const CLASH_PROXY_RAW_SHAPE: FieldShape = FieldShape::Object {
    fields: &[
        ("name", FieldShape::String),
        ("type", FieldShape::String),
        ("server", FieldShape::String),
        ("flow", FieldShape::String),
        ("fingerprint", FieldShape::String),
        ("udp-relay-mode", FieldShape::String),
    ],
    extends: &[],
};

/// Base string-accepting fields shared by every standard Clash proxy.
pub const CLASH_PROXY_BASE_SHAPE: FieldShape = FieldShape::Object {
    fields: &[
        ("name", FieldShape::String),
        ("server", FieldShape::String),
        ("interface-name", FieldShape::String),
        ("dialer-proxy", FieldShape::String),
    ],
    extends: &[],
};

/// Shape for Clash `reality-opts`.
pub const CLASH_REALITY_OPTS_SHAPE: FieldShape = FieldShape::Object {
    fields: &[
        ("public-key", FieldShape::String),
        ("short-id", FieldShape::String),
        ("spider-x", FieldShape::String),
    ],
    extends: &[],
};

/// Shape for Clash `ech-opts`.
pub const CLASH_ECH_OPTS_SHAPE: FieldShape = FieldShape::Object {
    fields: &[
        ("config", FieldShape::String),
        ("query-server-name", FieldShape::String),
    ],
    extends: &[],
};

/// Base string-accepting fields shared by every TLS-capable Clash proxy.
pub const CLASH_PROXY_BASE_TLS_SHAPE: FieldShape = FieldShape::Object {
    fields: &[
        ("alpn", FieldShape::Array(&FieldShape::String)),
        ("servername", FieldShape::String),
        ("sni", FieldShape::String),
        ("fingerprint", FieldShape::String),
        ("client-fingerprint", FieldShape::String),
        ("reality-opts", CLASH_REALITY_OPTS_SHAPE),
        ("ech-opts", CLASH_ECH_OPTS_SHAPE),
        ("certificate", FieldShape::String),
        ("private-key", FieldShape::String),
    ],
    extends: &[&CLASH_PROXY_BASE_SHAPE],
};

/// Shape for Clash `ws-opts`.
pub const CLASH_WS_OPTS_SHAPE: FieldShape = FieldShape::Object {
    fields: &[
        ("path", FieldShape::String),
        (
            "headers",
            FieldShape::Record {
                key: &FieldShape::String,
                value: &FieldShape::String,
            },
        ),
        ("early-data-header-name", FieldShape::String),
    ],
    extends: &[],
};

/// Shape for Clash `h2-opts`.
pub const CLASH_H2_OPTS_SHAPE: FieldShape = FieldShape::Object {
    fields: &[
        ("host", FieldShape::Array(&FieldShape::String)),
        ("path", FieldShape::String),
    ],
    extends: &[],
};

/// Shape for Clash `http-opts`.
pub const CLASH_HTTP_OPTS_SHAPE: FieldShape = FieldShape::Object {
    fields: &[
        ("method", FieldShape::String),
        ("path", FieldShape::Array(&FieldShape::String)),
        (
            "headers",
            FieldShape::Record {
                key: &FieldShape::String,
                value: &FieldShape::Array(&FieldShape::String),
            },
        ),
    ],
    extends: &[],
};

/// Shape for Clash `grpc-opts`.
pub const CLASH_GRPC_OPTS_SHAPE: FieldShape = FieldShape::Object {
    fields: &[("grpc-service-name", FieldShape::String)],
    extends: &[],
};

/// Base string-accepting fields shared by V2Ray-transport-capable proxies.
pub const CLASH_PROXY_BASE_TRANSPORT_SHAPE: FieldShape = FieldShape::Object {
    fields: &[
        ("ws-opts", CLASH_WS_OPTS_SHAPE),
        ("h2-opts", CLASH_H2_OPTS_SHAPE),
        ("http-opts", CLASH_HTTP_OPTS_SHAPE),
        ("grpc-opts", CLASH_GRPC_OPTS_SHAPE),
    ],
    extends: &[&CLASH_PROXY_BASE_TLS_SHAPE],
};

/// Base string-accepting fields shared by VMess and VLESS proxies.
pub const CLASH_PROXY_BASE_VMESS_OR_VLESS_SHAPE: FieldShape = FieldShape::Object {
    fields: &[("uuid", FieldShape::String)],
    extends: &[&CLASH_PROXY_BASE_TRANSPORT_SHAPE],
};
