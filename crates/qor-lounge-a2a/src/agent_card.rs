//! Signed Agent Card profile (§5.1): per A2A v1.0 §8.4 cards are
//! canonicalized via RFC 8785 JCS excluding `signatures` and signed
//! with RFC 7515 JWS. QorLounge profiles the JWS `alg` to the
//! post-quantum set — RFC 9964 `ml-dsa-65` or the RFC 10073 composite
//! `mldsa65-ed25519-sha512` — never classical-only. Controller key
//! lineage is the agent's ioID / KERI KEL, verified offline via
//! `qor-verify-core::verify_kel_chain`.

use crate::{
    err, is_b64u, KeyRing, LoungeError, LoungeResult, REJECT_LOUNGE_INVALID,
    REJECT_SIGNATURE,
};
use qor_verify_core::dsse_v2::{b64url_decode, b64url_decoded_len};
use qor_verify_core::{canonicalize, parse_strict, pq, verify_kel_chain, AlgorithmId, Value};

/// JWS `alg` values the QorLounge Agent Card profile admits — PQ only.
const CARD_JWS_ALGS: [AlgorithmId; 2] = [
    AlgorithmId::MlDsa65,
    AlgorithmId::MlDsa65Ed25519Rfc10073,
];

/// Canonical signing bytes of an Agent Card: RFC 8785 JCS over the
/// card **excluding** its `signatures` member (A2A v1.0 §8.4).
pub fn canonical_card_bytes(card: &Value) -> LoungeResult<Vec<u8>> {
    let mut body = card.clone();
    match &mut body {
        Value::Object(rows) => rows.retain(|(k, _)| k != "signatures"),
        _ => return err(REJECT_LOUNGE_INVALID, "agent card must be a JSON object"),
    }
    Ok(canonicalize(&body))
}

/// Cryptographically verify one flattened-JSON JWS (`{protected,
/// signature}` — detached-payload profile, optional `payload` member
/// must equal `detached_payload_b64`) over an Agent Card.
///
/// `detached_payload_b64` is the base64url of `canonical_card_bytes`.
/// `keys` pins `kid` header values → public keys. Returns the decoded
/// payload bytes on success — verification strictly precedes payload
/// JSON parsing (callers `parse_strict` afterwards).
pub fn verify_agent_card_jws(
    jws: &Value,
    detached_payload_b64: &str,
    keys: &KeyRing,
) -> LoungeResult<Vec<u8>> {
    let rows = match jws {
        Value::Object(r) => r,
        _ => {
            return err(
                REJECT_LOUNGE_INVALID,
                "agent card signature must be a flattened JWS object",
            )
        }
    };
    if rows.iter().any(|(k, _)| !["protected", "payload", "signature"].contains(&k.as_str()))
        || jws.get("protected").is_none()
        || jws.get("signature").is_none()
    {
        return err(REJECT_LOUNGE_INVALID, "JWS members must be protected/signature(/payload)");
    }
    let protected_b64 = jws.get("protected").and_then(Value::as_str).unwrap_or("");
    let sig_b64 = jws.get("signature").and_then(Value::as_str).unwrap_or("");
    if !is_b64u(&Value::String(protected_b64.into()))
        || !is_b64u(&Value::String(sig_b64.into()))
    {
        return err(REJECT_LOUNGE_INVALID, "JWS members must be unpadded base64url");
    }
    let payload_b64 = match jws.get("payload") {
        None => detached_payload_b64,
        Some(p) => {
            let s = p.as_str().unwrap_or("");
            if s != detached_payload_b64 {
                return err(
                    REJECT_LOUNGE_INVALID,
                    "embedded JWS payload does not match the detached card bytes",
                );
            }
            s
        }
    };
    // Protected header: `alg` must be in the PQ profile set; `kid`
    // selects the pinned key.
    let hlen = b64url_decoded_len(protected_b64.as_bytes())
        .map_err(|e| LoungeError::new(REJECT_LOUNGE_INVALID, format!("protected: {e:?}")))?;
    let mut hraw = vec![0u8; hlen];
    let n = b64url_decode(protected_b64.as_bytes(), &mut hraw)
        .map_err(|e| LoungeError::new(REJECT_LOUNGE_INVALID, format!("protected: {e:?}")))?;
    hraw.truncate(n);
    let header = parse_strict(&hraw)
        .map_err(|e| LoungeError::new(REJECT_LOUNGE_INVALID, format!("protected JCS: {e:?}")))?;
    let alg_name = header.get("alg").and_then(Value::as_str).unwrap_or("");
    let alg = AlgorithmId::from_name(alg_name).ok_or_else(|| {
        LoungeError::new(REJECT_LOUNGE_INVALID, "JWS alg outside the registered set")
    })?;
    if !CARD_JWS_ALGS.contains(&alg) {
        return err(
            REJECT_LOUNGE_INVALID,
            "agent card JWS alg outside the post-quantum profile",
        );
    }
    let kid = header.get("kid").and_then(Value::as_str).unwrap_or("");
    if kid.is_empty() {
        return err(REJECT_LOUNGE_INVALID, "JWS header requires a kid");
    }
    let pinned = keys.get(kid).ok_or_else(|| {
        LoungeError::new(REJECT_SIGNATURE, "JWS kid not pinned")
    })?;
    if pinned.alg != alg {
        return err(REJECT_SIGNATURE, "JWS alg does not match the pinned key");
    }
    let slen = b64url_decoded_len(sig_b64.as_bytes())
        .map_err(|e| LoungeError::new(REJECT_LOUNGE_INVALID, format!("signature: {e:?}")))?;
    let mut sig = vec![0u8; slen];
    let n = b64url_decode(sig_b64.as_bytes(), &mut sig)
        .map_err(|e| LoungeError::new(REJECT_LOUNGE_INVALID, format!("signature: {e:?}")))?;
    sig.truncate(n);
    // RFC 7515 signing input: ASCII(b64(protected) || "." || b64(payload)).
    let mut input = Vec::with_capacity(protected_b64.len() + 1 + payload_b64.len());
    input.extend_from_slice(protected_b64.as_bytes());
    input.push(b'.');
    input.extend_from_slice(payload_b64.as_bytes());
    pq::verify(alg, &pinned.public_key, &input, b"", &sig)
        .map_err(|_| LoungeError::new(REJECT_SIGNATURE, "agent card JWS check failed"))?;
    let plen = b64url_decoded_len(payload_b64.as_bytes())
        .map_err(|e| LoungeError::new(REJECT_LOUNGE_INVALID, format!("payload: {e:?}")))?;
    let mut payload = vec![0u8; plen];
    let n = b64url_decode(payload_b64.as_bytes(), &mut payload)
        .map_err(|e| LoungeError::new(REJECT_LOUNGE_INVALID, format!("payload: {e:?}")))?;
    payload.truncate(n);
    Ok(payload)
}

/// Verify the controller's ioID / KERI KEL key lineage offline:
/// `verify_kel_chain` over the ordered event list, then the head
/// event's `current_keys` must contain the card-signing
/// `{alg, pub_b64u}` pair — the KEL attests non-equivocating lineage
/// for exactly the key peers verify.
pub fn check_controller_key_lineage(
    kel_events: &[&[u8]],
    alg: AlgorithmId,
    public_key_b64u: &str,
) -> LoungeResult<()> {
    verify_kel_chain(kel_events)
        .map_err(|_| LoungeError::new(REJECT_SIGNATURE, "controller KEL chain failed"))?;
    let head = kel_events.last().copied().unwrap_or(b"");
    let event = parse_strict(head)
        .map_err(|e| LoungeError::new(REJECT_LOUNGE_INVALID, format!("KEL head: {e:?}")))?;
    let keys = event
        .get("current_keys")
        .and_then(Value::as_array)
        .ok_or_else(|| {
            LoungeError::new(REJECT_LOUNGE_INVALID, "KEL head lacks current_keys")
        })?;
    let bound = keys.iter().any(|k| {
        k.get("alg").and_then(Value::as_str) == Some(alg.name())
            && k.get("pub_b64u").and_then(Value::as_str) == Some(public_key_b64u)
    });
    if !bound {
        return err(
            REJECT_SIGNATURE,
            "card-signing key is not bound by the controller KEL head",
        );
    }
    Ok(())
}
