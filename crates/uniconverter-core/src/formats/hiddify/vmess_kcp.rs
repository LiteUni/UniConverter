//! Bidirectional Hiddify VMess `kcp` transport and `finalmask.udp` (`mkcp-legacy`) codec.

use serde_json::{Map, Value};

use crate::ir::{MkcpHeader, MkcpTransport, Transport};
use crate::wire::helpers::{self, FieldError};

fn parse_kcp_header(raw: &str, path: &str) -> Result<Option<MkcpHeader>, FieldError> {
    match raw.to_ascii_lowercase().as_str() {
        "" | "none" | "noop" => Ok(None),
        "srtp" => Ok(Some(MkcpHeader::Srtp)),
        "utp" => Ok(Some(MkcpHeader::Utp)),
        "wechat" | "wechat-video" => Ok(Some(MkcpHeader::WechatVideo)),
        "dtls" => Ok(Some(MkcpHeader::Dtls)),
        "wireguard" => Ok(Some(MkcpHeader::Wireguard)),
        "dns" => Ok(Some(MkcpHeader::Dns)),
        other => Err(FieldError::field(
            path,
            format!("Hiddify sing-box does not support mKCP header \"{other}\""),
        )),
    }
}

/// Parses a Hiddify VMess `kcp` transport and optional `finalmask` object.
///
/// # Errors
///
/// Returns [`FieldError`] when a `kcp` or `finalmask.udp` field is invalid or unsupported.
pub(super) fn parse_kcp(
    transport_obj: &Map<String, Value>,
    finalmask_obj: Option<&Map<String, Value>>,
) -> Result<Transport, FieldError> {
    let mut kcp = MkcpTransport {
        mtu: helpers::optional_u32(transport_obj, "mtu", "transport.mtu")?,
        tti: helpers::optional_u32(transport_obj, "tti", "transport.tti")?,
        uplink_capacity: helpers::optional_u32(
            transport_obj,
            "uplink_capacity",
            "transport.uplink_capacity",
        )?,
        downlink_capacity: helpers::optional_u32(
            transport_obj,
            "downlink_capacity",
            "transport.downlink_capacity",
        )?,
        congestion: helpers::optional_bool(transport_obj, "congestion", "transport.congestion")?,
        read_buffer: helpers::optional_u32(transport_obj, "read_buffer", "transport.read_buffer")?,
        write_buffer: helpers::optional_u32(
            transport_obj,
            "max_sending_window",
            "transport.max_sending_window",
        )?,
        seed: None,
        header: None,
    };

    if let Some(mask) = finalmask_obj {
        if mask.get("tcp").is_some_and(|v| !v.is_null()) {
            return Err(FieldError::field(
                "finalmask.tcp",
                "hiddify does not support finalmask.tcp on VMess kcp",
            ));
        }
        if let Some(raw_udp) = mask.get("udp").filter(|v| !v.is_null()) {
            let entries = raw_udp
                .as_array()
                .ok_or_else(|| FieldError::field("finalmask.udp", "expected array"))?;
            for (idx, item) in entries.iter().enumerate() {
                let entry_path = format!("finalmask.udp.{idx}");
                let entry = item
                    .as_object()
                    .ok_or_else(|| FieldError::field(&entry_path, "expected object"))?;
                let mask_type =
                    helpers::required_str(entry, "type", &format!("{entry_path}.type"))?;
                if mask_type != "mkcp-legacy" {
                    return Err(FieldError::field(
                        &format!("{entry_path}.type"),
                        format!("unsupported finalmask UDP mask type \"{mask_type}\""),
                    ));
                }
                if let Some(settings) =
                    helpers::optional_object(entry, "settings", &format!("{entry_path}.settings"))?
                {
                    if let Some(seed) = helpers::optional_str(
                        settings,
                        "value",
                        &format!("{entry_path}.settings.value"),
                    )? && !seed.is_empty()
                    {
                        kcp.seed = Some(seed.to_owned());
                    }
                    if let Some(header) = helpers::optional_str(
                        settings,
                        "header",
                        &format!("{entry_path}.settings.header"),
                    )? {
                        kcp.header =
                            parse_kcp_header(header, &format!("{entry_path}.settings.header"))?;
                    }
                }
            }
        }
    }

    Ok(Transport::Mkcp(kcp))
}

/// Emits Hiddify VMess `kcp` transport and `finalmask.udp` JSON objects.
///
/// The seed mask is always emitted first and the header mask second because Xray reverses
/// `finalmask` entries so the header wraps outermost.
pub(super) fn emit_kcp(kcp: &MkcpTransport) -> (Value, Value) {
    let mut transport = Map::new();
    transport.insert("type".to_owned(), Value::String("kcp".to_owned()));
    helpers::insert_if_some(
        &mut transport,
        "mtu",
        kcp.mtu.map(|v| Value::Number(v.into())),
    );
    helpers::insert_if_some(
        &mut transport,
        "tti",
        kcp.tti.map(|v| Value::Number(v.into())),
    );
    helpers::insert_if_some(
        &mut transport,
        "uplink_capacity",
        kcp.uplink_capacity.map(|v| Value::Number(v.into())),
    );
    helpers::insert_if_some(
        &mut transport,
        "downlink_capacity",
        kcp.downlink_capacity.map(|v| Value::Number(v.into())),
    );
    helpers::insert_if_some(
        &mut transport,
        "max_sending_window",
        kcp.write_buffer.map(|v| Value::Number(v.into())),
    );

    let mut seed_mask = Map::new();
    seed_mask.insert("type".to_owned(), Value::String("mkcp-legacy".to_owned()));
    if let Some(seed) = kcp.seed.as_deref()
        && !seed.is_empty()
    {
        let mut settings = Map::new();
        settings.insert("value".to_owned(), Value::String(seed.to_owned()));
        seed_mask.insert("settings".to_owned(), Value::Object(settings));
    }

    let mut udp_masks = vec![Value::Object(seed_mask)];
    if let Some(header) = kcp.header {
        let mut header_mask = Map::new();
        header_mask.insert("type".to_owned(), Value::String("mkcp-legacy".to_owned()));
        let mut settings = Map::new();
        settings.insert(
            "header".to_owned(),
            Value::String(header.as_hiddify_str().to_owned()),
        );
        header_mask.insert("settings".to_owned(), Value::Object(settings));
        udp_masks.push(Value::Object(header_mask));
    }

    let mut finalmask = Map::new();
    finalmask.insert("udp".to_owned(), Value::Array(udp_masks));
    (Value::Object(transport), Value::Object(finalmask))
}
