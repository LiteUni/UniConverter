//! Bidirectional Hiddify AmneziaWG (`endpoints` `type: "awg"`) codec.

use serde_json::{Map, Value};

use crate::formats::EmitOptions;
use crate::formats::singbox_common::{self as sb_common, dial, protocols};
use crate::ir::{AmneziaWgOptions, IrNode, IrProtocol, RangeOrInt, WireGuardProxy};
use crate::wire::helpers::{self, FieldError};

fn parse_awg_options(obj: &Map<String, Value>) -> Result<AmneziaWgOptions, FieldError> {
    let p = "awg";
    Ok(AmneziaWgOptions {
        jc: helpers::optional_u32(obj, "jc", &format!("{p}.jc"))?,
        jmin: helpers::optional_u32(obj, "jmin", &format!("{p}.jmin"))?,
        jmax: helpers::optional_u32(obj, "jmax", &format!("{p}.jmax"))?,
        s1: helpers::optional_u32(obj, "s1", &format!("{p}.s1"))?,
        s2: helpers::optional_u32(obj, "s2", &format!("{p}.s2"))?,
        s3: helpers::optional_u32(obj, "s3", &format!("{p}.s3"))?,
        s4: helpers::optional_u32(obj, "s4", &format!("{p}.s4"))?,
        h1: sb_common::optional_range_or_int(obj, "h1", &format!("{p}.h1"))?,
        h2: sb_common::optional_range_or_int(obj, "h2", &format!("{p}.h2"))?,
        h3: sb_common::optional_range_or_int(obj, "h3", &format!("{p}.h3"))?,
        h4: sb_common::optional_range_or_int(obj, "h4", &format!("{p}.h4"))?,
        i1: sb_common::optional_non_empty_str(obj, "i1", &format!("{p}.i1"))?.map(str::to_owned),
        i2: sb_common::optional_non_empty_str(obj, "i2", &format!("{p}.i2"))?.map(str::to_owned),
        i3: sb_common::optional_non_empty_str(obj, "i3", &format!("{p}.i3"))?.map(str::to_owned),
        i4: sb_common::optional_non_empty_str(obj, "i4", &format!("{p}.i4"))?.map(str::to_owned),
        i5: sb_common::optional_non_empty_str(obj, "i5", &format!("{p}.i5"))?.map(str::to_owned),
        header_protection_key: sb_common::optional_non_empty_str(
            obj,
            "header_protection_key",
            &format!("{p}.header_protection_key"),
        )?
        .map(str::to_owned),
        content_padding_addition: sb_common::optional_range_or_int(
            obj,
            "content_padding_addition",
            &format!("{p}.content_padding_addition"),
        )?,
        rekey_after_time: sb_common::optional_range_or_int(
            obj,
            "rekey_after_time",
            &format!("{p}.rekey_after_time"),
        )?,
        rekey_timeout: sb_common::optional_range_or_int(
            obj,
            "rekey_timeout",
            &format!("{p}.rekey_timeout"),
        )?,
        reject_after_time: sb_common::optional_range_or_int(
            obj,
            "reject_after_time",
            &format!("{p}.reject_after_time"),
        )?,
        keepalive_timeout: sb_common::optional_range_or_int(
            obj,
            "keepalive_timeout",
            &format!("{p}.keepalive_timeout"),
        )?,
        max_handshake_attempts: sb_common::optional_range_or_int(
            obj,
            "max_handshake_attempts",
            &format!("{p}.max_handshake_attempts"),
        )?,
        random_trailers: helpers::optional_bool(
            obj,
            "random_trailers",
            &format!("{p}.random_trailers"),
        )?,
        disable_cookies: helpers::optional_bool(
            obj,
            "disable_cookies",
            &format!("{p}.disable_cookies"),
        )?,
    })
}

fn insert_nonzero_u32(out: &mut Map<String, Value>, key: &str, value: Option<u32>) {
    if let Some(num) = value
        && num != 0
    {
        out.insert(key.to_owned(), Value::Number(num.into()));
    }
}

fn insert_nonempty_range_str(out: &mut Map<String, Value>, key: &str, value: Option<&RangeOrInt>) {
    let Some(range) = value else {
        return;
    };
    let text = match range {
        RangeOrInt::Range(s) if !s.is_empty() => s.clone(),
        RangeOrInt::Int(n) if *n != 0 => n.to_string(),
        _ => return,
    };
    out.insert(key.to_owned(), Value::String(text));
}

fn emit_awg_options(awg: &AmneziaWgOptions) -> Map<String, Value> {
    let mut out = Map::new();
    insert_nonzero_u32(&mut out, "jc", awg.jc);
    insert_nonzero_u32(&mut out, "jmin", awg.jmin);
    insert_nonzero_u32(&mut out, "jmax", awg.jmax);
    insert_nonzero_u32(&mut out, "s1", awg.s1);
    insert_nonzero_u32(&mut out, "s2", awg.s2);
    insert_nonzero_u32(&mut out, "s3", awg.s3);
    insert_nonzero_u32(&mut out, "s4", awg.s4);

    insert_nonempty_range_str(&mut out, "h1", awg.h1.as_ref());
    insert_nonempty_range_str(&mut out, "h2", awg.h2.as_ref());
    insert_nonempty_range_str(&mut out, "h3", awg.h3.as_ref());
    insert_nonempty_range_str(&mut out, "h4", awg.h4.as_ref());

    sb_common::insert_str(&mut out, "i1", awg.i1.as_deref().filter(|s| !s.is_empty()));
    sb_common::insert_str(&mut out, "i2", awg.i2.as_deref().filter(|s| !s.is_empty()));
    sb_common::insert_str(&mut out, "i3", awg.i3.as_deref().filter(|s| !s.is_empty()));
    sb_common::insert_str(&mut out, "i4", awg.i4.as_deref().filter(|s| !s.is_empty()));
    sb_common::insert_str(&mut out, "i5", awg.i5.as_deref().filter(|s| !s.is_empty()));
    sb_common::insert_str(
        &mut out,
        "header_protection_key",
        awg.header_protection_key
            .as_deref()
            .filter(|s| !s.is_empty()),
    );

    insert_nonempty_range_str(
        &mut out,
        "content_padding_addition",
        awg.content_padding_addition.as_ref(),
    );
    insert_nonempty_range_str(&mut out, "rekey_after_time", awg.rekey_after_time.as_ref());
    insert_nonempty_range_str(&mut out, "rekey_timeout", awg.rekey_timeout.as_ref());
    insert_nonempty_range_str(
        &mut out,
        "reject_after_time",
        awg.reject_after_time.as_ref(),
    );
    insert_nonempty_range_str(
        &mut out,
        "keepalive_timeout",
        awg.keepalive_timeout.as_ref(),
    );
    insert_nonempty_range_str(
        &mut out,
        "max_handshake_attempts",
        awg.max_handshake_attempts.as_ref(),
    );

    if awg.random_trailers == Some(true) {
        out.insert("random_trailers".to_owned(), Value::Bool(true));
    }
    if awg.disable_cookies == Some(true) {
        out.insert("disable_cookies".to_owned(), Value::Bool(true));
    }
    out
}

/// Parses a Hiddify `awg` endpoint (using peer `preshared_key`, unlike upstream `pre_shared_key`).
///
/// # Errors
///
/// Returns [`FieldError`] when required WireGuard/AWG fields are missing or malformed.
pub(super) fn parse_awg(obj: &Map<String, Value>) -> Result<IrNode, FieldError> {
    let tag = helpers::required_str(obj, "tag", "tag")?.to_owned();
    let mut wg = protocols::parse_wireguard_base(obj, "preshared_key")?;
    let awg_opts = match helpers::optional_object(obj, "awg", "awg")? {
        Some(awg_obj) => parse_awg_options(awg_obj)?,
        None => AmneziaWgOptions::default(),
    };
    wg.awg = Some(awg_opts);
    let dial_opts = dial::parse_dial_fields(obj, false)?;
    Ok(IrNode {
        tag,
        protocol: IrProtocol::WireGuard(Box::new(wg)),
        dial: dial_opts,
        auxiliary: false,
    })
}

/// Emits a Hiddify `awg` endpoint using peer `preshared_key`.
///
/// # Errors
///
/// Returns [`FieldError`] when the node does not carry AmneziaWG options.
pub(super) fn emit_awg(
    node: &IrNode,
    wg: &WireGuardProxy,
    options: &EmitOptions,
) -> Result<Map<String, Value>, FieldError> {
    let Some(awg_opts) = &wg.awg else {
        return Err(FieldError::new("expected AmneziaWG options"));
    };
    let mut out = protocols::emit_wireguard_base(node, wg, options, "awg", "preshared_key");
    let awg_map = emit_awg_options(awg_opts);
    // Insert `awg` before `peers` for stable output matching the legacy schema shape.
    let peers = out.remove("peers");
    out.insert("awg".to_owned(), Value::Object(awg_map));
    helpers::insert_if_some(&mut out, "peers", peers);
    Ok(out)
}
