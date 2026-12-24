//! SCRAPI SCITT client (§4.1): registers an RFC 9995 COSE Hash
//! Envelope via `POST /entries` (`Content-Type: application/cose`),
//! handling `201` synchronous issuance and `202` + `Location` +
//! `Retry-After` deferred issuance (poll `GET /entries/{entry_id}`:
//! `204` pending, `200` issued). Returned RFC 9942 COSE Receipts are
//! validated by `anchor_v2::validate_cose_receipt` — `394`/`395`/`396`,
//! detached `nil` payload — and the envelope's `kid` must be pinned by
//! `/.well-known/scitt-keys` keys in the policy.
//!
//! Wire bytes are real CBOR (definite-length, canonical int-keyed
//! maps); no CBOR dependency — the COSE members used by the kernel are
//! mapped onto `jcs::Value` with bstr → lowercase-hex strings, exactly
//! matching the T-0272/T-0273 corpus representation.

use crate::{AnchorError, AnchorTransport, TransportRequest};
use qor_verify_core::anchor_v2::{
    validate_cose_receipt, validate_hash_envelope, AnchorPolicy, CoseReceiptInfo,
    COSE_ALG_MLDSA65, PAYLOAD_HASH_ALG_SHA256, SESSION_CONTENT_TYPE,
};
use qor_verify_core::jcs::Value;

// --- minimal CBOR subset (definite lengths only) ---------------------

/// Internal CBOR tree. Maps carry `i64` keys (all COSE label maps do).
#[derive(Clone, Debug, PartialEq)]
pub enum Cbor {
    Int(i64),
    Bytes(Vec<u8>),
    Text(String),
    Arr(Vec<Cbor>),
    Map(Vec<(i64, Cbor)>),
    Tag(u64, Box<Cbor>),
    Nil,
}

fn enc_head(out: &mut Vec<u8>, major: u8, arg: u64) {
    let m = major << 5;
    match arg {
        0..=23 => out.push(m | arg as u8),
        24..=0xff => out.extend_from_slice(&[m | 24, arg as u8]),
        0x100..=0xffff => {
            out.push(m | 25);
            out.extend_from_slice(&(arg as u16).to_be_bytes());
        }
        0x1_0000..=0xffff_ffff => {
            out.push(m | 26);
            out.extend_from_slice(&(arg as u32).to_be_bytes());
        }
        _ => {
            out.push(m | 27);
            out.extend_from_slice(&arg.to_be_bytes());
        }
    }
}

/// Canonical encode (int map keys sorted ascending).
pub fn cbor_encode(v: &Cbor, out: &mut Vec<u8>) {
    match v {
        Cbor::Int(i) if *i >= 0 => enc_head(out, 0, *i as u64),
        Cbor::Int(i) => enc_head(out, 1, (-1 - *i) as u64),
        Cbor::Bytes(b) => {
            enc_head(out, 2, b.len() as u64);
            out.extend_from_slice(b);
        }
        Cbor::Text(s) => {
            enc_head(out, 3, s.len() as u64);
            out.extend_from_slice(s.as_bytes());
        }
        Cbor::Arr(items) => {
            enc_head(out, 4, items.len() as u64);
            for i in items {
                cbor_encode(i, out);
            }
        }
        Cbor::Map(rows) => {
            let mut sorted = rows.clone();
            sorted.sort_by_key(|(k, _)| *k);
            enc_head(out, 5, sorted.len() as u64);
            for (k, val) in &sorted {
                enc_head(out, 0, *k as u64); // label maps are non-negative ints
                cbor_encode(val, out);
            }
        }
        Cbor::Tag(t, inner) => {
            enc_head(out, 6, *t);
            cbor_encode(inner, out);
        }
        Cbor::Nil => out.push(0xf6),
    }
}

fn dec_head(b: &[u8], i: usize) -> Result<(u8, u64, usize), AnchorError> {
    let first = *b.get(i).ok_or(AnchorError::Malformed)?;
    let (major, info) = (first >> 5, first & 0x1f);
    let (arg, used) = match info {
        0..=23 => (info as u64, 0),
        24 => (*b.get(i + 1).ok_or(AnchorError::Malformed)? as u64, 1),
        25 => (
            u16::from_be_bytes(
                b.get(i + 1..i + 3).ok_or(AnchorError::Malformed)?.try_into().unwrap(),
            ) as u64,
            2,
        ),
        26 => (
            u32::from_be_bytes(
                b.get(i + 1..i + 5).ok_or(AnchorError::Malformed)?.try_into().unwrap(),
            ) as u64,
            4,
        ),
        27 => (
            u64::from_be_bytes(
                b.get(i + 1..i + 9).ok_or(AnchorError::Malformed)?.try_into().unwrap(),
            ),
            8,
        ),
        _ => return Err(AnchorError::Malformed), // indefinite lengths reject
    };
    Ok((major, arg, i + 1 + used))
}

/// Decode one definite-length CBOR item; returns the item and the
/// number of bytes consumed.
pub fn cbor_decode(b: &[u8]) -> Result<(Cbor, usize), AnchorError> {
    let (major, arg, mut i) = dec_head(b, 0)?;
    let v = match major {
        0 => Cbor::Int(arg as i64),
        1 => {
            if arg > i64::MAX as u64 {
                return Err(AnchorError::Malformed);
            }
            Cbor::Int(-1 - arg as i64)
        }
        2 => {
            let end = i.checked_add(arg as usize).ok_or(AnchorError::Malformed)?;
            let s = b.get(i..end).ok_or(AnchorError::Malformed)?;
            i = end;
            Cbor::Bytes(s.to_vec())
        }
        3 => {
            let end = i.checked_add(arg as usize).ok_or(AnchorError::Malformed)?;
            let s = b.get(i..end).ok_or(AnchorError::Malformed)?;
            i = end;
            Cbor::Text(core::str::from_utf8(s).map_err(|_| AnchorError::Malformed)?.to_string())
        }
        4 => {
            let mut items = Vec::with_capacity(arg.min(1024) as usize);
            for _ in 0..arg {
                let (item, n) = cbor_decode(&b[i..])?;
                i += n;
                items.push(item);
            }
            Cbor::Arr(items)
        }
        5 => {
            let mut rows = Vec::with_capacity(arg.min(1024) as usize);
            for _ in 0..arg {
                let (k, n) = cbor_decode(&b[i..])?;
                i += n;
                let Cbor::Int(ki) = k else {
                    return Err(AnchorError::Malformed);
                };
                let (val, n) = cbor_decode(&b[i..])?;
                i += n;
                rows.push((ki, val));
            }
            Cbor::Map(rows)
        }
        6 => {
            let (inner, n) = cbor_decode(&b[i..])?;
            i += n;
            Cbor::Tag(arg, Box::new(inner))
        }
        7 if arg == 22 => Cbor::Nil,
        _ => return Err(AnchorError::Malformed),
    };
    Ok((v, i))
}

fn hex(b: &[u8]) -> String {
    const H: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(b.len() * 2);
    for x in b {
        s.push(H[(x >> 4) as usize] as char);
        s.push(H[(x & 15) as usize] as char);
    }
    s
}

fn decode_hex32(s: &str) -> Result<[u8; 32], AnchorError> {
    if s.len() != 64 || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(AnchorError::Malformed);
    }
    let mut out = [0u8; 32];
    for i in 0..32 {
        out[i] = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).map_err(|_| AnchorError::Malformed)?;
    }
    Ok(out)
}

/// Map a decoded CBOR tree onto the kernel's `jcs::Value`
/// representation: bstr → lowercase hex, int-keyed maps →
/// decimal-string keys.
pub fn cbor_to_value(v: &Cbor) -> Result<Value, AnchorError> {
    Ok(match v {
        Cbor::Int(i) => Value::Int(*i),
        Cbor::Bytes(b) => Value::String(hex(b)),
        Cbor::Text(s) => Value::String(s.clone()),
        Cbor::Arr(items) => Value::Array(
            items.iter().map(cbor_to_value).collect::<Result<_, _>>()?,
        ),
        Cbor::Map(rows) => Value::Object(
            rows.iter()
                .map(|(k, v)| Ok((k.to_string(), cbor_to_value(v)?)))
                .collect::<Result<Vec<_>, AnchorError>>()?,
        ),
        Cbor::Tag(_, inner) => cbor_to_value(inner)?,
        Cbor::Nil => Value::Null,
    })
}

/// Decode a wire COSE array (optionally `#6.18`-tagged):
/// `[protected_bstr, unprotected_map, payload, signature_bstr]` → the
/// kernel's `{protected, unprotected, payload, signature}` Value. An
/// inline bstr payload maps to `payload: null` +
/// `payload_hash_sha256` (the RFC 9995 hash-envelope digest).
pub fn decode_cose_structure(bytes: &[u8]) -> Result<Value, AnchorError> {
    let (cbor, used) = cbor_decode(bytes)?;
    if used != bytes.len() {
        return Err(AnchorError::Malformed); // trailing bytes reject
    }
    let inner = match cbor {
        Cbor::Tag(_, boxed) => *boxed,
        other => other,
    };
    let Cbor::Arr(parts) = inner else {
        return Err(AnchorError::Malformed);
    };
    if parts.len() != 4 {
        return Err(AnchorError::Malformed);
    }
    let Cbor::Bytes(prot_bytes) = &parts[0] else {
        return Err(AnchorError::Malformed);
    };
    let (prot, n) = cbor_decode(prot_bytes)?;
    if n != prot_bytes.len() {
        return Err(AnchorError::Malformed);
    }
    let protected = cbor_to_value(&prot)?;
    let unprotected = cbor_to_value(&parts[1])?;
    let Cbor::Bytes(sig) = &parts[3] else {
        return Err(AnchorError::Malformed);
    };
    let mut obj = vec![
        ("protected".to_string(), protected),
        ("unprotected".to_string(), unprotected),
        ("payload".to_string(), Value::Null),
        ("signature".to_string(), Value::String(hex(sig))),
    ];
    match &parts[2] {
        Cbor::Nil => {}
        Cbor::Bytes(hash) => {
            obj.push(("payload_hash_sha256".to_string(), Value::String(hex(hash))));
        }
        _ => return Err(AnchorError::Malformed),
    }
    Ok(Value::Object(obj))
}

// --- envelope build + encode -----------------------------------------

/// Build the kernel-shaped `qor` RFC 9995 hash envelope (detached
/// payload + named digest member): protected closed to
/// `{1,4,15,258,259,260}` with `1=-49` (ML-DSA-65), `4=kid`,
/// `15={1:iss,2:sub}`, `258=-16` (SHA-256), `259=session content type`,
/// optional `260` payload location; `unprotected` empty; `payload`
/// `nil`.
pub fn build_hash_envelope(
    iss: &str,
    sub: &str,
    kid: &[u8; 32],
    payload_hash_sha256: &[u8; 32],
    payload_location: Option<&str>,
) -> Result<Value, AnchorError> {
    if iss.is_empty() || sub.is_empty() {
        return Err(AnchorError::Malformed);
    }
    let mut protected = vec![
        ("1".to_string(), Value::Int(COSE_ALG_MLDSA65)),
        ("4".to_string(), Value::String(hex(kid))),
        (
            "15".to_string(),
            Value::Object(vec![
                ("1".to_string(), Value::String(iss.to_string())),
                ("2".to_string(), Value::String(sub.to_string())),
            ]),
        ),
        ("258".to_string(), Value::Int(PAYLOAD_HASH_ALG_SHA256)),
        ("259".to_string(), Value::String(SESSION_CONTENT_TYPE.to_string())),
    ];
    if let Some(loc) = payload_location {
        if loc.is_empty() {
            return Err(AnchorError::Malformed);
        }
        protected.push(("260".to_string(), Value::String(loc.to_string())));
    }
    let env = Value::Object(vec![
        ("protected".to_string(), Value::Object(protected)),
        ("unprotected".to_string(), Value::Object(Vec::new())),
        (
            "payload_hash_sha256".to_string(),
            Value::String(hex(payload_hash_sha256)),
        ),
        ("payload".to_string(), Value::Null),
    ]);
    // Fail closed: the builder output must pass the kernel validator.
    validate_hash_envelope(&env).map_err(AnchorError::Verify)?;
    Ok(env)
}

/// Encode a kernel-shaped hash envelope as a wire `application/cose`
/// COSE_Sign1 body: `Tag 18 [ protected_bstr, unprotected_map,
/// digest_bstr, signature_bstr ]`. The envelope is re-validated before
/// encoding; the digest rides the payload slot per RFC 9995.
pub fn encode_envelope_cose(env: &Value, signature: &[u8]) -> Result<Vec<u8>, AnchorError> {
    let info = validate_hash_envelope(env).map_err(AnchorError::Verify)?;
    let prot_v = env.get("protected").ok_or(AnchorError::Malformed)?;
    let loc = prot_v.get("260").and_then(|v| v.as_str());
    let mut prot = vec![
        (1, Cbor::Int(COSE_ALG_MLDSA65)),
        (4, Cbor::Bytes(info.kid.to_vec())),
        (
            15,
            Cbor::Map(vec![
                (1, Cbor::Text(info.iss.clone())),
                (2, Cbor::Text(info.sub.clone())),
            ]),
        ),
        (258, Cbor::Int(PAYLOAD_HASH_ALG_SHA256)),
        (259, Cbor::Text(SESSION_CONTENT_TYPE.to_string())),
    ];
    if let Some(l) = loc {
        prot.push((260, Cbor::Text(l.to_string())));
    }
    let mut prot_bytes = Vec::new();
    cbor_encode(&Cbor::Map(prot), &mut prot_bytes);
    let body = Cbor::Tag(
        18,
        Box::new(Cbor::Arr(vec![
            Cbor::Bytes(prot_bytes),
            Cbor::Map(Vec::new()),
            Cbor::Bytes(info.payload_hash_sha256.to_vec()),
            Cbor::Bytes(signature.to_vec()),
        ])),
    );
    let mut out = Vec::new();
    cbor_encode(&body, &mut out);
    Ok(out)
}

// --- SCRAPI ----------------------------------------------------------

/// A pinned `/.well-known/scitt-keys` entry.
#[derive(Clone, Debug)]
pub struct ScittKey {
    pub kid: [u8; 32],
    pub issuer: String,
}

/// Fetch and validate `GET {base}/.well-known/scitt-keys` →
/// `{ "keys": [ { "kid": <hex64|b64>, "alg": -49, "issuer": str } ] }`.
/// Only `alg = -49` (ML-DSA-65) keys are returned — anything else
/// fails closed per the `qor.anchor_policy.v2` contract.
pub fn fetch_scitt_keys(
    transport: &mut impl AnchorTransport,
    base_url: &str,
) -> Result<Vec<ScittKey>, AnchorError> {
    let url = format!("{}/.well-known/scitt-keys", base_url.trim_end_matches('/'));
    let resp = transport.request(&TransportRequest::get(&url))?;
    if resp.status != 200 {
        return Err(AnchorError::Http(resp.status));
    }
    let doc: serde_json::Value =
        serde_json::from_slice(&resp.body).map_err(|_| AnchorError::Malformed)?;
    let keys = doc
        .get("keys")
        .and_then(|k| k.as_array())
        .ok_or(AnchorError::Missing("keys"))?;
    let mut out = Vec::new();
    for k in keys {
        if k.get("alg").and_then(|a| a.as_i64()) != Some(COSE_ALG_MLDSA65) {
            return Err(AnchorError::UnsupportedAlg);
        }
        let issuer = k
            .get("issuer")
            .and_then(|i| i.as_str())
            .filter(|s| !s.is_empty())
            .ok_or(AnchorError::Malformed)?
            .to_string();
        let kid_str = k
            .get("kid")
            .and_then(|k| k.as_str())
            .ok_or(AnchorError::Missing("kid"))?;
        let kid = match decode_hex32(kid_str) {
            Ok(h) => h,
            Err(_) => {
                let b = qor_verify_core::b64_decode_strict(kid_str)
                    .map_err(|_| AnchorError::Malformed)?;
                if b.len() != 32 {
                    return Err(AnchorError::Malformed);
                }
                b.try_into().unwrap()
            }
        };
        out.push(ScittKey { kid, issuer });
    }
    Ok(out)
}

/// Register a COSE hash envelope (wire bytes from
/// [`encode_envelope_cose`]) per SCRAPI: `POST {base}/entries` with
/// `Content-Type: application/cose`.
///
/// - `201` → body is the issued RFC 9942 receipt → decoded + validated.
/// - `202` → requires `Location`; polls `GET {base}{location}` up to
///   `max_polls` times: `204` pending, `200` issued. `Retry-After` is
///   honored only as a *bound* (`> retry_cap_secs` rejects) — the
///   client never sleeps, keeping tests deterministic.
///
/// Any other status, missing `Location`, or pending exhaustion is an
/// error — never a fabricated receipt.
pub fn register_statement(
    transport: &mut impl AnchorTransport,
    base_url: &str,
    cose_bytes: &[u8],
    max_polls: u32,
    retry_cap_secs: u64,
) -> Result<CoseReceiptInfo, AnchorError> {
    let base = base_url.trim_end_matches('/');
    let url = format!("{base}/entries");
    let mut req = TransportRequest::post(&url, "application/cose", cose_bytes);
    req.headers.push(("Accept", "application/cose"));
    let resp = transport.request(&req)?;
    let receipt_bytes = match resp.status {
        201 => resp.body,
        202 => {
            let location = resp.header("Location").ok_or(AnchorError::Missing("Location"))?;
            if location.is_empty() || location.starts_with("http") {
                return Err(AnchorError::Malformed); // only same-origin paths
            }
            if let Some(ra) = resp.header("Retry-After") {
                let secs: u64 = ra.parse().map_err(|_| AnchorError::Malformed)?;
                if secs > retry_cap_secs {
                    return Err(AnchorError::Pending);
                }
            }
            let entry_url = format!("{base}{location}");
            let mut issued = None;
            for _ in 0..max_polls {
                let r = transport.request(&TransportRequest::get(&entry_url))?;
                match r.status {
                    204 => continue,
                    200 => {
                        issued = Some(r.body);
                        break;
                    }
                    s => return Err(AnchorError::Http(s)),
                }
            }
            issued.ok_or(AnchorError::Pending)?
        }
        s => return Err(AnchorError::Http(s)),
    };
    validate_receipt_bytes(&receipt_bytes)
}

/// Decode + validate a wire RFC 9942 COSE Receipt (`394`/`395`/`396`,
/// detached `nil` payload) via the kernel validator.
pub fn validate_receipt_bytes(bytes: &[u8]) -> Result<CoseReceiptInfo, AnchorError> {
    let v = decode_cose_structure(bytes)?;
    validate_cose_receipt(&v).map_err(AnchorError::Verify)
}

/// Evaluate SCITT rail-A evidence end-to-end through the cryptographic
/// quorum path: the envelope is re-validated and its `kid` must be
/// policy-trusted (kernel check), the receipt validated, and any
/// cosigned checkpoints verified.
pub fn evaluate_scitt_anchor(
    anchor: &qor_verify_core::anchor_v2::AnchorDoc,
    policy: &AnchorPolicy,
) -> Result<qor_verify_core::anchor_v2::AnchorSummary, AnchorError> {
    Ok(qor_verify_core::anchor_v2::evaluate_anchor_policy(anchor, policy)?)
}
