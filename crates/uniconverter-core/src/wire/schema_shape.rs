//! Static field-shape descriptors used by YAML parsing to preserve string scalars.

/// Describes which nested positions in a configuration schema accept string values.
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

    /// Returns `(key, value)` shapes for records or unions containing a record branch.
    #[must_use]
    pub fn record_shapes(&self) -> Option<(&'static Self, &'static Self)> {
        match self {
            Self::Record { key, value } => Some((*key, *value)),
            Self::Union(options) => options.iter().find_map(Self::record_shapes),
            Self::String | Self::Object { .. } | Self::Array(_) | Self::Other => None,
        }
    }
}

/// String-or-number union shape used by XHTTP and AmneziaWG range fields.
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

/// Base string-accepting fields shared by dial-only Clash proxies (`direct`, `reject`, `tailscale`).
pub const CLASH_DIAL_ONLY_SHAPE: FieldShape = FieldShape::Object {
    fields: &[
        ("name", FieldShape::String),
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

const ANYTLS_SHAPE: FieldShape = FieldShape::Object {
    fields: &[("password", FieldShape::String)],
    extends: &[&CLASH_PROXY_BASE_TLS_SHAPE],
};

const HTTP_SHAPE: FieldShape = FieldShape::Object {
    fields: &[
        ("username", FieldShape::String),
        ("password", FieldShape::String),
    ],
    extends: &[&CLASH_PROXY_BASE_TLS_SHAPE],
};

const HYSTERIA_SHAPE: FieldShape = FieldShape::Object {
    fields: &[
        ("auth-str", FieldShape::String),
        ("obfs", FieldShape::String),
        ("up", FieldShape::String),
        ("down", FieldShape::String),
    ],
    extends: &[&CLASH_PROXY_BASE_TLS_SHAPE],
};

const HYSTERIA2_SHAPE: FieldShape = FieldShape::Object {
    fields: &[
        ("password", FieldShape::String),
        ("up", FieldShape::String),
        ("down", FieldShape::String),
        ("obfs", FieldShape::String),
        ("obfs-password", FieldShape::String),
        ("ports", FieldShape::String),
        ("hop-interval", FieldShape::String),
    ],
    extends: &[&CLASH_PROXY_BASE_TLS_SHAPE],
};

const SS_PLUGIN_OPTS_SHAPE: FieldShape = FieldShape::Object {
    fields: &[
        ("host", FieldShape::String),
        ("path", FieldShape::String),
        ("password", FieldShape::String),
    ],
    extends: &[],
};

const SHADOWSOCKS_SHAPE: FieldShape = FieldShape::Object {
    fields: &[
        ("password", FieldShape::String),
        ("client-fingerprint", FieldShape::String),
        ("plugin-opts", SS_PLUGIN_OPTS_SHAPE),
    ],
    extends: &[&CLASH_PROXY_BASE_SHAPE],
};

const SNELL_OBFS_OPTS_SHAPE: FieldShape = FieldShape::Object {
    fields: &[
        ("mode", FieldShape::String),
        ("host", FieldShape::String),
        ("password", FieldShape::String),
    ],
    extends: &[],
};

const SNELL_SHAPE: FieldShape = FieldShape::Object {
    fields: &[
        ("psk", FieldShape::String),
        ("obfs-opts", SNELL_OBFS_OPTS_SHAPE),
    ],
    extends: &[&CLASH_PROXY_BASE_SHAPE],
};

const SOCKS5_SHAPE: FieldShape = FieldShape::Object {
    fields: &[
        ("username", FieldShape::String),
        ("password", FieldShape::String),
    ],
    extends: &[&CLASH_PROXY_BASE_TLS_SHAPE],
};

const SSH_SHAPE: FieldShape = FieldShape::Object {
    fields: &[
        ("username", FieldShape::String),
        ("password", FieldShape::String),
        ("private-key", FieldShape::String),
        ("private-key-passphrase", FieldShape::String),
        ("host-key", FieldShape::Array(&FieldShape::String)),
        (
            "host-key-algorithms",
            FieldShape::Array(&FieldShape::String),
        ),
    ],
    extends: &[&CLASH_PROXY_BASE_SHAPE],
};

const TROJAN_SHAPE: FieldShape = FieldShape::Object {
    fields: &[("password", FieldShape::String)],
    extends: &[&CLASH_PROXY_BASE_TRANSPORT_SHAPE],
};

const TUIC_SHAPE: FieldShape = FieldShape::Object {
    fields: &[
        ("uuid", FieldShape::String),
        ("password", FieldShape::String),
    ],
    extends: &[&CLASH_PROXY_BASE_TLS_SHAPE],
};

const TAILSCALE_SHAPE: FieldShape = FieldShape::Object {
    fields: &[
        ("auth-key", FieldShape::String),
        ("control-url", FieldShape::String),
        ("state-dir", FieldShape::String),
        ("hostname", FieldShape::String),
        ("exit-node", FieldShape::String),
    ],
    extends: &[&CLASH_DIAL_ONLY_SHAPE],
};

const OPENVPN_SHAPE: FieldShape = FieldShape::Object {
    fields: &[
        ("name", FieldShape::String),
        ("server", FieldShape::String),
        ("username", FieldShape::String),
        ("password", FieldShape::String),
        ("ca", FieldShape::String),
        ("cert", FieldShape::String),
        ("key", FieldShape::String),
        ("tls-auth", FieldShape::String),
        ("tls-crypt", FieldShape::String),
        ("tls-crypt-v2", FieldShape::String),
        ("key-direction", FieldShape::String),
        ("cipher", FieldShape::String),
        ("data-ciphers", FieldShape::Array(&FieldShape::String)),
        ("data-ciphers-fallback", FieldShape::String),
        ("auth", FieldShape::String),
        ("comp-lzo", FieldShape::String),
        ("dev", FieldShape::String),
        ("interface-name", FieldShape::String),
        ("dialer-proxy", FieldShape::String),
    ],
    extends: &[],
};

const MKCP_OPTS_SHAPE: FieldShape = FieldShape::Object {
    fields: &[("seed", FieldShape::String), ("header", FieldShape::String)],
    extends: &[],
};

const VMESS_SHAPE: FieldShape = FieldShape::Object {
    fields: &[
        ("type", FieldShape::String),
        ("network", FieldShape::String),
        ("cipher", FieldShape::String),
        ("packet-encoding", FieldShape::String),
        ("mkcp-opts", MKCP_OPTS_SHAPE),
    ],
    extends: &[&CLASH_PROXY_BASE_VMESS_OR_VLESS_SHAPE],
};

const XHTTP_REUSE_SHAPE: FieldShape = FieldShape::Object {
    fields: &[
        ("max-concurrency", CLASH_RANGE_SHAPE),
        ("max-connections", CLASH_RANGE_SHAPE),
        ("c-max-reuse-times", CLASH_RANGE_SHAPE),
        ("h-max-request-times", CLASH_RANGE_SHAPE),
        ("h-max-reusable-secs", CLASH_RANGE_SHAPE),
    ],
    extends: &[],
};

const XHTTP_DOWNLOAD_SHAPE: FieldShape = FieldShape::Object {
    fields: &[
        ("path", FieldShape::String),
        ("host", FieldShape::String),
        (
            "headers",
            FieldShape::Record {
                key: &FieldShape::String,
                value: &FieldShape::String,
            },
        ),
        ("reuse-settings", XHTTP_REUSE_SHAPE),
        ("server", FieldShape::String),
        ("alpn", FieldShape::Array(&FieldShape::String)),
        ("fingerprint", FieldShape::String),
        ("certificate", FieldShape::String),
        ("private-key", FieldShape::String),
        ("servername", FieldShape::String),
        ("client-fingerprint", FieldShape::String),
        ("reality-opts", CLASH_REALITY_OPTS_SHAPE),
        ("ech-opts", CLASH_ECH_OPTS_SHAPE),
    ],
    extends: &[],
};

const XHTTP_OPTS_SHAPE: FieldShape = FieldShape::Object {
    fields: &[
        ("mode", FieldShape::String),
        ("path", FieldShape::String),
        ("host", FieldShape::String),
        (
            "headers",
            FieldShape::Record {
                key: &FieldShape::String,
                value: &FieldShape::String,
            },
        ),
        ("x-padding-bytes", CLASH_RANGE_SHAPE),
        ("x-padding-key", FieldShape::String),
        ("x-padding-header", FieldShape::String),
        ("x-padding-placement", FieldShape::String),
        ("x-padding-method", FieldShape::String),
        ("uplink-http-method", FieldShape::String),
        ("session-placement", FieldShape::String),
        ("session-key", FieldShape::String),
        ("seq-placement", FieldShape::String),
        ("seq-key", FieldShape::String),
        ("uplink-data-placement", FieldShape::String),
        ("uplink-data-key", FieldShape::String),
        ("uplink-chunk-size", CLASH_RANGE_SHAPE),
        ("sc-max-each-post-bytes", CLASH_RANGE_SHAPE),
        ("sc-min-posts-interval-ms", CLASH_RANGE_SHAPE),
        ("reuse-settings", XHTTP_REUSE_SHAPE),
        ("download-settings", XHTTP_DOWNLOAD_SHAPE),
    ],
    extends: &[],
};

const VLESS_SHAPE: FieldShape = FieldShape::Object {
    fields: &[
        ("type", FieldShape::String),
        ("network", FieldShape::String),
        ("flow", FieldShape::String),
        ("security", FieldShape::String),
        ("encryption", FieldShape::String),
        ("client-version", FieldShape::String),
        ("packet-encoding", FieldShape::String),
        ("xhttp-opts", XHTTP_OPTS_SHAPE),
    ],
    extends: &[&CLASH_PROXY_BASE_VMESS_OR_VLESS_SHAPE],
};

const RESERVED_SHAPE: FieldShape =
    FieldShape::Union(&[FieldShape::Array(&FieldShape::Other), FieldShape::String]);

const WG_PEER_SHAPE: FieldShape = FieldShape::Object {
    fields: &[
        ("server", FieldShape::String),
        ("public-key", FieldShape::String),
        ("pre-shared-key", FieldShape::String),
        ("allowed-ips", FieldShape::Array(&FieldShape::String)),
        ("reserved", RESERVED_SHAPE),
    ],
    extends: &[],
};

const AMNEZIA_WG_SHAPE: FieldShape = FieldShape::Object {
    fields: &[
        ("h1", CLASH_RANGE_SHAPE),
        ("h2", CLASH_RANGE_SHAPE),
        ("h3", CLASH_RANGE_SHAPE),
        ("h4", CLASH_RANGE_SHAPE),
        ("i1", FieldShape::String),
        ("i2", FieldShape::String),
        ("i3", FieldShape::String),
        ("i4", FieldShape::String),
        ("i5", FieldShape::String),
        ("header-protection-key", FieldShape::String),
        ("content-padding-addition", CLASH_RANGE_SHAPE),
        ("rekey-after-time", CLASH_RANGE_SHAPE),
        ("rekey-timeout", CLASH_RANGE_SHAPE),
        ("reject-after-time", CLASH_RANGE_SHAPE),
        ("keepalive-timeout", CLASH_RANGE_SHAPE),
        ("max-handshake-attempts", CLASH_RANGE_SHAPE),
    ],
    extends: &[],
};

const WIREGUARD_SHAPE: FieldShape = FieldShape::Object {
    fields: &[
        ("type", FieldShape::String),
        ("private-key", FieldShape::String),
        ("public-key", FieldShape::String),
        ("pre-shared-key", FieldShape::String),
        ("ip", FieldShape::String),
        ("ipv6", FieldShape::String),
        ("reserved", RESERVED_SHAPE),
        ("allowed-ips", FieldShape::Array(&FieldShape::String)),
        ("amnezia-wg-option", AMNEZIA_WG_SHAPE),
        ("peers", FieldShape::Array(&WG_PEER_SHAPE)),
    ],
    extends: &[&CLASH_PROXY_BASE_SHAPE],
};

const MIERU_SHAPE: FieldShape = FieldShape::Object {
    fields: &[
        ("type", FieldShape::String),
        ("port-range", FieldShape::String),
        ("transport", FieldShape::String),
        ("username", FieldShape::String),
        ("password", FieldShape::String),
        ("multiplexing", FieldShape::String),
        ("handshake-mode", FieldShape::String),
        ("traffic-pattern", FieldShape::String),
    ],
    extends: &[&CLASH_PROXY_BASE_SHAPE],
};

const SUDOKU_HTTPMASK_SHAPE: FieldShape = FieldShape::Object {
    fields: &[
        ("mode", FieldShape::String),
        ("host", FieldShape::String),
        ("path-root", FieldShape::String),
        ("multiplex", FieldShape::String),
    ],
    extends: &[],
};

const SUDOKU_SHAPE: FieldShape = FieldShape::Object {
    fields: &[
        ("type", FieldShape::String),
        ("key", FieldShape::String),
        ("aead-method", FieldShape::String),
        ("table-type", FieldShape::String),
        ("custom-table", FieldShape::String),
        ("custom-tables", FieldShape::Array(&FieldShape::String)),
        ("multiplex", FieldShape::String),
        ("http-mask-multiplex", FieldShape::String),
        ("http-mask-mode", FieldShape::String),
        ("http-mask-host", FieldShape::String),
        ("path-root", FieldShape::String),
        ("httpmask", SUDOKU_HTTPMASK_SHAPE),
    ],
    extends: &[&CLASH_PROXY_BASE_TLS_SHAPE],
};

const SHADOWQUIC_SHAPE: FieldShape = FieldShape::Object {
    fields: &[
        ("type", FieldShape::String),
        ("username", FieldShape::String),
        ("password", FieldShape::String),
        ("sni", FieldShape::String),
        ("alpn", FieldShape::Array(&FieldShape::String)),
        ("congestion-controller", FieldShape::String),
    ],
    extends: &[&CLASH_PROXY_BASE_SHAPE],
};

const TRUSTTUNNEL_SHAPE: FieldShape = FieldShape::Object {
    fields: &[
        ("type", FieldShape::String),
        ("username", FieldShape::String),
        ("password", FieldShape::String),
        ("congestion-controller", FieldShape::String),
    ],
    extends: &[&CLASH_PROXY_BASE_TLS_SHAPE],
};

const MASQUE_SHAPE: FieldShape = FieldShape::Object {
    fields: &[
        ("type", FieldShape::String),
        ("private-key", FieldShape::String),
        ("public-key", FieldShape::String),
        ("ip", FieldShape::String),
        ("ipv6", FieldShape::String),
        ("uri", FieldShape::String),
        ("sni", FieldShape::String),
        ("network", FieldShape::String),
    ],
    extends: &[&CLASH_PROXY_BASE_SHAPE],
};

const NAIVE_EXTRA_HEADERS_VALUE_SHAPE: FieldShape =
    FieldShape::Union(&[FieldShape::String, FieldShape::Array(&FieldShape::String)]);

const NAIVE_EXTRA_HEADERS_SHAPE: FieldShape = FieldShape::Union(&[
    FieldShape::String,
    FieldShape::Record {
        key: &FieldShape::String,
        value: &NAIVE_EXTRA_HEADERS_VALUE_SHAPE,
    },
]);

/// String-preservation shape for Clash `naive` proxies.
pub const CLASH_NAIVE_SHAPE: FieldShape = FieldShape::Object {
    fields: &[
        ("type", FieldShape::String),
        ("username", FieldShape::String),
        ("password", FieldShape::String),
        ("protocol", FieldShape::String),
        ("proto", FieldShape::String),
        ("sni", FieldShape::String),
        ("servername", FieldShape::String),
        ("extra-headers", NAIVE_EXTRA_HEADERS_SHAPE),
        ("ca", FieldShape::String),
        ("congestion-controller", FieldShape::String),
        ("ech-opts", CLASH_ECH_OPTS_SHAPE),
    ],
    extends: &[&CLASH_PROXY_BASE_SHAPE],
};

/// Returns the Clash string-preservation shape for `proxy_type`, falling back to raw fields.
#[must_use]
pub fn clash_proxy_shape(proxy_type: Option<&str>) -> &'static FieldShape {
    let Some(name) = proxy_type else {
        return &CLASH_PROXY_RAW_SHAPE;
    };
    match name {
        "anytls" => &ANYTLS_SHAPE,
        "direct" | "reject" => &CLASH_DIAL_ONLY_SHAPE,
        "http" => &HTTP_SHAPE,
        "hysteria" => &HYSTERIA_SHAPE,
        "hysteria2" => &HYSTERIA2_SHAPE,
        "ss" => &SHADOWSOCKS_SHAPE,
        "snell" => &SNELL_SHAPE,
        "socks5" => &SOCKS5_SHAPE,
        "ssh" => &SSH_SHAPE,
        "trojan" => &TROJAN_SHAPE,
        "tuic" => &TUIC_SHAPE,
        "tailscale" => &TAILSCALE_SHAPE,
        "openvpn" => &OPENVPN_SHAPE,
        "vmess" => &VMESS_SHAPE,
        "vless" => &VLESS_SHAPE,
        "wireguard" => &WIREGUARD_SHAPE,
        "mieru" => &MIERU_SHAPE,
        "sudoku" => &SUDOKU_SHAPE,
        "shadowquic" => &SHADOWQUIC_SHAPE,
        "trusttunnel" => &TRUSTTUNNEL_SHAPE,
        "masque" => &MASQUE_SHAPE,
        "naive" => &CLASH_NAIVE_SHAPE,
        _ => &CLASH_PROXY_RAW_SHAPE,
    }
}
