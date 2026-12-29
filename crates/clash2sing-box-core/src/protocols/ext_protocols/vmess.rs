//! VMess protocol converter with optional Hiddify mKCP transport support.

use serde_json::{Map, Value};

use super::helpers::{
    coerce_required_number, insert_bool, insert_str, optional_enum_str, optional_positive_int,
    required_enum_str, required_number, validate_dial_fields, validate_tls_fields,
    validate_transport_option_blocks,
};
use crate::common::dial::{insert_dial_fields, insert_network_field};
use crate::common::multiplex::convert_multiplex;
use crate::common::tls::convert_tls;
use crate::common::transport::{convert_transport, map_kcp_header};
use crate::common::{insert_if_some, optional_bool, optional_object, optional_str, required_str};
use crate::envelope::{ConvertedProxy, as_outbound};
use crate::options::SingboxVariant;
use crate::protocols::ProtocolError;
use crate::schema_shape::{CLASH_PROXY_BASE_VMESS_OR_VLESS_SHAPE, FieldShape};

const VMESS_NETWORKS: &[&str] = &["ws", "h2", "http", "grpc", "tcp", "kcp"];
const VMESS_CIPHERS: &[&str] = &["aes-128-gcm", "chacha20-poly1305", "auto", "none", "zero"];
const PACKET_ENCODINGS: &[&str] = &["packetaddr", "xudp"];

const MKCP_OPTS_SHAPE: FieldShape = FieldShape::Object {
    fields: &[("seed", FieldShape::String), ("header", FieldShape::String)],
    extends: &[],
};

/// String-preservation field shape for VMess Clash proxies.
pub(super) const FIELD_SHAPE: FieldShape = FieldShape::Object {
    fields: &[
        ("type", FieldShape::String),
        ("network", FieldShape::String),
        ("cipher", FieldShape::String),
        ("packet-encoding", FieldShape::String),
        ("mkcp-opts", MKCP_OPTS_SHAPE),
    ],
    extends: &[&CLASH_PROXY_BASE_VMESS_OR_VLESS_SHAPE],
};

fn build_kcp(
    opts: Option<&Map<String, Value>>,
    variant: SingboxVariant,
) -> Result<(Value, Value), ProtocolError> {
    if variant == SingboxVariant::Upstream {
        return Err(ProtocolError::new(
            "sing-box does not support the V2Ray transport \"kcp\" without --variant hiddify",
        ));
    }

    let mut mtu = None;
    let mut tti = None;
    let mut uplink_capacity = None;
    let mut downlink_capacity = None;
    let mut write_buffer = None;
    let mut seed = None;
    let mut mapped_header = None;

    if let Some(mkcp) = opts {
        mtu = optional_positive_int(mkcp, "mtu", "mkcp-opts.mtu")?;
        tti = optional_positive_int(mkcp, "tti", "mkcp-opts.tti")?;
        uplink_capacity =
            optional_positive_int(mkcp, "uplink-capacity", "mkcp-opts.uplink-capacity")?;
        downlink_capacity =
            optional_positive_int(mkcp, "downlink-capacity", "mkcp-opts.downlink-capacity")?;
        optional_bool(mkcp, "congestion", "mkcp-opts.congestion")?;
        write_buffer = optional_positive_int(mkcp, "write-buffer", "mkcp-opts.write-buffer")?;
        optional_positive_int(mkcp, "read-buffer", "mkcp-opts.read-buffer")?;
        seed = optional_str(mkcp, "seed", "mkcp-opts.seed")?;
        if let Some(raw_header) = optional_str(mkcp, "header", "mkcp-opts.header")? {
            mapped_header = map_kcp_header(raw_header)?;
        }
    }

    let mut transport = Map::new();
    transport.insert("type".to_owned(), Value::String("kcp".to_owned()));
    insert_if_some(&mut transport, "mtu", mtu);
    insert_if_some(&mut transport, "tti", tti);
    insert_if_some(&mut transport, "uplink_capacity", uplink_capacity);
    insert_if_some(&mut transport, "downlink_capacity", downlink_capacity);
    insert_if_some(&mut transport, "max_sending_window", write_buffer);

    // Security mask goes first because Xray reverses finalmask entries so the header wraps outermost.
    let mut seed_mask = Map::new();
    seed_mask.insert("type".to_owned(), Value::String("mkcp-legacy".to_owned()));
    if let Some(seed_value) = seed
        && !seed_value.is_empty()
    {
        let mut settings = Map::new();
        settings.insert("value".to_owned(), Value::String(seed_value.to_owned()));
        seed_mask.insert("settings".to_owned(), Value::Object(settings));
    }

    let mut udp_masks = vec![Value::Object(seed_mask)];
    if let Some(header_value) = mapped_header {
        let mut header_mask = Map::new();
        header_mask.insert("type".to_owned(), Value::String("mkcp-legacy".to_owned()));
        let mut settings = Map::new();
        settings.insert("header".to_owned(), Value::String(header_value.to_owned()));
        header_mask.insert("settings".to_owned(), Value::Object(settings));
        udp_masks.push(Value::Object(header_mask));
    }

    let mut finalmask = Map::new();
    finalmask.insert("udp".to_owned(), Value::Array(udp_masks));
    Ok((Value::Object(transport), Value::Object(finalmask)))
}

pub(super) fn convert(
    proxy: &Map<String, Value>,
    variant: SingboxVariant,
) -> Result<ConvertedProxy, ProtocolError> {
    let name = required_str(proxy, "name", "name")?;
    let server = required_str(proxy, "server", "server")?;
    let port = required_number(proxy, "port", "port")?;
    validate_dial_fields(proxy)?;
    validate_tls_fields(proxy)?;
    validate_transport_option_blocks(proxy)?;

    let uuid = required_str(proxy, "uuid", "uuid")?;
    let packet_encoding = optional_enum_str(
        proxy,
        "packet-encoding",
        "packet-encoding",
        PACKET_ENCODINGS,
    )?;
    let network = optional_enum_str(proxy, "network", "network", VMESS_NETWORKS)?;
    let alter_id = coerce_required_number(proxy, "alterId", "alterId")?;
    let cipher = required_enum_str(proxy, "cipher", "cipher", VMESS_CIPHERS)?;
    let global_padding = optional_bool(proxy, "global-padding", "global-padding")?;
    let authenticated_length =
        optional_bool(proxy, "authenticated-length", "authenticated-length")?;
    let mkcp_opts = optional_object(proxy, "mkcp-opts", "mkcp-opts")?;

    let (transport, finalmask) = if network == Some("kcp") || mkcp_opts.is_some() {
        let (kcp_transport, kcp_finalmask) = build_kcp(mkcp_opts, variant)?;
        (Some(kcp_transport), Some(kcp_finalmask))
    } else {
        (convert_transport(proxy)?, None)
    };

    let multiplex = convert_multiplex(proxy.get("smux"))?;
    let tls = if optional_bool(proxy, "tls", "tls")? == Some(true) {
        Some(convert_tls(proxy)?)
    } else {
        None
    };

    let mut out = Map::new();
    out.insert("type".to_owned(), Value::String("vmess".to_owned()));
    out.insert("tag".to_owned(), Value::String(name.to_owned()));
    out.insert("server".to_owned(), Value::String(server.to_owned()));
    out.insert("server_port".to_owned(), port);
    insert_dial_fields(&mut out, proxy)?;
    insert_network_field(&mut out, proxy)?;
    out.insert("uuid".to_owned(), Value::String(uuid.to_owned()));
    out.insert("security".to_owned(), Value::String(cipher.to_owned()));
    out.insert("alter_id".to_owned(), alter_id);
    insert_bool(&mut out, "global_padding", global_padding);
    insert_bool(&mut out, "authenticated_length", authenticated_length);
    insert_str(&mut out, "packet_encoding", packet_encoding);
    insert_if_some(&mut out, "transport", transport);
    insert_if_some(&mut out, "finalmask", finalmask);
    insert_if_some(&mut out, "multiplex", multiplex);
    insert_if_some(&mut out, "tls", tls);

    Ok(as_outbound(Value::Object(out)))
}
