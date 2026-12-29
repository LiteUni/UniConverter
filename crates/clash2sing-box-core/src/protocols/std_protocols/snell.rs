//! Snell converter (version 4 only, matching the overlap between mihomo and sing-box).

use serde_json::{Map, Value};

use super::validation;
use crate::common::{self, dial};
use crate::envelope::{self, ConvertedProxy};
use crate::protocols::ProtocolError;

pub(super) fn convert_snell(proxy: &Map<String, Value>) -> Result<ConvertedProxy, ProtocolError> {
    let mut out = validation::build_outbound_header(proxy, "snell")?;
    dial::insert_network_field(&mut out, proxy)?;

    let psk = common::required_str(proxy, "psk", "psk")?;
    let version = validation::coerce_optional_number(proxy, "version", "version")?;
    if version.map(f64::to_bits) != Some(4.0_f64.to_bits()) {
        return Err(ProtocolError::new(format!(
            "sing-box implements Snell versions 4 and 6, but this proxy uses version {}",
            validation::format_js_number(version.unwrap_or(1.0))
        )));
    }
    let reuse = common::optional_bool(proxy, "reuse", "reuse")?;

    let mut obfs_mode: Option<&str> = None;
    let mut obfs_host: Option<&str> = None;
    if let Some(obfs) = common::optional_object(proxy, "obfs-opts", "obfs-opts")? {
        let mode = common::optional_str(obfs, "mode", "obfs-opts.mode")?;
        let host = common::optional_str(obfs, "host", "obfs-opts.host")?;
        common::optional_str(obfs, "password", "obfs-opts.password")?;
        validation::coerce_optional_number(obfs, "version", "obfs-opts.version")?;
        if let Some(mode_name) = mode {
            match mode_name {
                "http" | "tls" => {
                    obfs_mode = Some(mode_name);
                    obfs_host = host;
                }
                "none" => {}
                other => {
                    return Err(ProtocolError::new(format!(
                        "sing-box does not support the Snell obfs mode \"{other}\""
                    )));
                }
            }
        }
    }

    out.insert("version".to_owned(), Value::Number(4_u64.into()));
    out.insert("psk".to_owned(), Value::String(psk.to_owned()));
    if let Some(flag) = reuse {
        out.insert("reuse".to_owned(), Value::Bool(flag));
    }
    if let Some(mode) = obfs_mode {
        out.insert("obfs_mode".to_owned(), Value::String(mode.to_owned()));
        if let Some(host) = obfs_host {
            out.insert("obfs_host".to_owned(), Value::String(host.to_owned()));
        }
    }

    Ok(envelope::as_outbound(Value::Object(out)))
}
