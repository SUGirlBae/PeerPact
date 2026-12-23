//! WASM adapter for the same signed HTTP wire. Exact uint64 values are passed
//! to JS storage as decimal strings; only Rust serializes wire numeric fields.
use super::*;
use serde::Deserialize;
use serde_json::{json, Value};
use wasm_bindgen::prelude::*;

fn ident(v: &str) -> bool {
    !v.is_empty() && v.len() <= 128 && !v.chars().any(|c| c == '/' || c == '\\' || c.is_control())
}
fn error(status: u16, message: &str) -> Value {
    json!({"ok":false,"status":status,"error":message})
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Register {
    project_id: String,
    peer: String,
    pubkey_hex: String,
    ts_ms: u64,
    sig_hex: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Submit {
    project_id: String,
    #[serde(rename = "from")]
    sender: String,
    to: String,
    watermark: u64,
    ciphertext: String,
    pubkey_hex: String,
    ts_ms: u64,
    sig_hex: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Ack {
    project_id: String,
    peer: String,
    watermark: u64,
}

fn check(
    action: &str,
    body: &str,
    project: &str,
    peer: &str,
    header_key: &str,
    header_ts: &str,
    header_sig: &str,
    now: u64,
) -> Value {
    if !ident(project) || body.len() > 256 * 1024 {
        return error(400, "invalid project or body");
    }
    match action {
        "register" => {
            let Ok(v) = serde_json::from_str::<Register>(body) else {
                return error(400, "invalid register");
            };
            if v.project_id != project || !ident(&v.peer) {
                return error(403, "scope refused");
            }
            match verify_peer_signature(
                &v.pubkey_hex,
                v.ts_ms,
                &v.sig_hex,
                &v.peer,
                &register_message(project, &v.peer, v.ts_ms),
                now,
            ) {
                Ok(key) => json!({"ok":true,"peer":v.peer,"key":hex::encode(key)}),
                Err(e) => error(403, e),
            }
        }
        "submit" => {
            let Ok(v) = serde_json::from_str::<Submit>(body) else {
                return error(400, "invalid submit");
            };
            if v.project_id != project || !ident(&v.sender) || !ident(&v.to) {
                return error(403, "scope refused");
            }
            let Ok(ciphertext) = hex::decode(&v.ciphertext) else {
                return error(400, "invalid ciphertext");
            };
            if ciphertext.is_empty() || ciphertext.len() > 128 * 1024 {
                return error(400, "invalid ciphertext size");
            }
            let hash = ciphertext_hash(&ciphertext);
            match verify_peer_signature(
                &v.pubkey_hex,
                v.ts_ms,
                &v.sig_hex,
                &v.sender,
                &submit_message(project, &v.sender, &v.to, v.watermark, &hash),
                now,
            ) {
                Ok(key) => {
                    json!({"ok":true,"peer":v.sender,"key":hex::encode(key),"to":v.to,"watermark":v.watermark.to_string(),"ciphertext":hex::encode(&ciphertext),"ciphertext_hash":hash,"ciphertext_len":ciphertext.len()})
                }
                Err(e) => error(403, e),
            }
        }
        "drain" | "ack" | "ws" => {
            let (peer, offered) = if action == "ack" {
                let Ok(v) = serde_json::from_str::<Ack>(body) else {
                    return error(400, "invalid ack");
                };
                if v.project_id != project {
                    return error(403, "scope refused");
                }
                (v.peer, Some(v.watermark))
            } else {
                (peer.to_owned(), None)
            };
            if !ident(&peer) {
                return error(400, "invalid peer");
            }
            if header_key.is_empty() || header_ts.is_empty() || header_sig.is_empty() {
                return error(401, "missing peer proof");
            }
            let Ok(ts) = header_ts.parse() else {
                return error(403, "invalid auth timestamp");
            };
            match verify_peer_signature(
                header_key,
                ts,
                header_sig,
                &peer,
                &action_message(action, project, &peer, ts, offered),
                now,
            ) {
                Ok(key) => {
                    json!({"ok":true,"peer":peer,"key":hex::encode(key),"watermark":offered.map(|w|w.to_string()),"timestamp":ts.to_string()})
                }
                Err(e) => error(403, e),
            }
        }
        _ => error(404, "not found"),
    }
}

/// Validate and decode one hosted relay HTTP request using the native proof.
#[wasm_bindgen]
pub fn inspect_wire(
    action: &str,
    body: &str,
    project: &str,
    peer: &str,
    key: &str,
    ts: &str,
    sig: &str,
    now: &str,
) -> String {
    let value = match now.parse::<u64>() {
        Ok(now) => check(action, body, project, peer, key, ts, sig, now),
        Err(_) => error(400, "invalid clock"),
    };
    value.to_string()
}
/// Parse the existing authenticated WebSocket cumulative ACK without rounding.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WsAck {
    ack_watermark: u64,
}
#[wasm_bindgen]
pub fn inspect_ws_ack(body: &str) -> String {
    if body.len() > 128 {
        return String::new();
    }
    serde_json::from_str::<WsAck>(body)
        .map(|v| v.ack_watermark.to_string())
        .unwrap_or_default()
}

/// Shared monotonic watermark decision, without JS Number truncation.
#[wasm_bindgen]
pub fn advances(last: &str, offered: &str) -> bool {
    last.parse()
        .ok()
        .zip(offered.parse().ok())
        .is_some_and(|(l, o)| watermark_advances(l, o))
}
/// Shared next sequence; empty if invalid/overflow.
#[wasm_bindgen]
pub fn next_sequence(assigned: &str) -> String {
    assigned
        .parse()
        .ok()
        .and_then(next_delivery_sequence)
        .map(|v| v.to_string())
        .unwrap_or_default()
}
/// Shared monotonic bounded acknowledgement; empty if invalid/future.
#[wasm_bindgen]
pub fn ack_sequence(current: &str, assigned: &str, offered: &str) -> String {
    let values = current
        .parse()
        .ok()
        .zip(assigned.parse().ok())
        .zip(offered.parse().ok());
    values
        .and_then(|((c, a), o)| acknowledged(c, a, o))
        .map(|v| v.to_string())
        .unwrap_or_default()
}

/// Convert only known wire uint64 fields from exact decimal strings back into
/// JSON numbers. Internal SQL/JS storage never rounds them.
#[wasm_bindgen]
pub fn render_wire(input: &str) -> Result<String, JsValue> {
    let mut v: Value =
        serde_json::from_str(input).map_err(|_| JsValue::from_str("invalid response"))?;
    fn normalize(v: &mut Value) -> Option<()> {
        match v {
            Value::Array(items) => {
                for item in items {
                    normalize(item)?;
                }
            }
            Value::Object(fields) => {
                for (key, value) in fields {
                    if matches!(
                        key.as_str(),
                        "watermark" | "delivery_seq" | "last_watermark" | "delivered_watermark"
                    ) {
                        let number = value.as_str()?.parse::<u64>().ok()?;
                        *value = json!(number);
                    } else {
                        normalize(value)?;
                    }
                }
            }
            _ => {}
        }
        Some(())
    }
    normalize(&mut v).ok_or_else(|| JsValue::from_str("invalid wire integer"))?;
    Ok(v.to_string())
}

/// Fingerprint of an exact lowercase public signing key, or empty.
#[wasm_bindgen]
pub fn public_fingerprint(public_key: &str) -> String {
    if public_key.len() != 64
        || !public_key
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return String::new();
    }
    let Some(key) = hex::decode(public_key)
        .ok()
        .and_then(|v| <[u8; 32]>::try_from(v).ok())
    else {
        return String::new();
    };
    if VerifyingKey::from_bytes(&key).is_err() {
        return String::new();
    }
    fingerprint_from_pubkey(&key)
}
