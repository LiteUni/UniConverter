//! Static YAML string-preservation shapes for all 14 standard Clash proxy types.

use crate::schema_shape::{
    CLASH_PROXY_BASE_SHAPE, CLASH_PROXY_BASE_TLS_SHAPE, CLASH_PROXY_BASE_TRANSPORT_SHAPE,
    FieldShape,
};

const CLASH_DIAL_ONLY_SHAPE: FieldShape = FieldShape::Object {
    fields: &[
        ("name", FieldShape::String),
        ("interface-name", FieldShape::String),
        ("dialer-proxy", FieldShape::String),
    ],
    extends: &[],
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

pub(super) fn field_shape(proxy_type: &str) -> Option<&'static FieldShape> {
    match proxy_type {
        "anytls" => Some(&ANYTLS_SHAPE),
        "direct" | "reject" => Some(&CLASH_DIAL_ONLY_SHAPE),
        "http" => Some(&HTTP_SHAPE),
        "hysteria" => Some(&HYSTERIA_SHAPE),
        "hysteria2" => Some(&HYSTERIA2_SHAPE),
        "ss" => Some(&SHADOWSOCKS_SHAPE),
        "snell" => Some(&SNELL_SHAPE),
        "socks5" => Some(&SOCKS5_SHAPE),
        "ssh" => Some(&SSH_SHAPE),
        "trojan" => Some(&TROJAN_SHAPE),
        "tuic" => Some(&TUIC_SHAPE),
        "tailscale" => Some(&TAILSCALE_SHAPE),
        "openvpn" => Some(&OPENVPN_SHAPE),
        _ => None,
    }
}
