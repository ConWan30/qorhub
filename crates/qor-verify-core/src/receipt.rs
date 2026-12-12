//! Receipt envelope signatures only, not replay of match evidence or delegation policy.
use crate::{canonicalize, jcs::decode_hex, parse_strict, sha256_hex, Value, VerifyError};
use alloc::{string::String, vec::Vec};
use ed25519_dalek::{Signature, VerifyingKey};
use VerifyError::{BadKeyId, BadSignature, RoleKeyMismatch, SchemaError};

const SCHEMA: &str = "qor-receipt/v0";

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ReceiptVerdict {
    /// Envelope signatures only. Not a match verdict or a trust-tier award.
    Pass,
    Fail,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ReceiptSummary {
    pub verdict: ReceiptVerdict,
    pub receipt_jcs_sha256: String,
    pub schema: String,
    pub match_id: String,
    /// All valid signatures in home/away/referee order, not a list of trust roots.
    /// Only roles explicitly supplied in the caller's pins are trusted independently.
    pub verified_signers: Vec<String>,
    pub reason: Option<String>,
}

fn field<'a>(v: &'a Value, name: &str) -> Result<&'a Value, VerifyError> {
    v.get(name).ok_or(SchemaError)
}

fn text<'a>(v: &'a Value, name: &str) -> Result<&'a str, VerifyError> {
    field(v, name)?.as_str().ok_or(SchemaError)
}

// Closed objects use space-separated required and optional property names.
fn shape(v: &Value, required: &str, optional: &str) -> bool {
    matches!(v, Value::Object(rows) if required.split_whitespace().all(|k| v.get(k).is_some())
        && rows.iter().all(|(k,_)| required.split_whitespace().chain(optional.split_whitespace()).any(|s| s == k)))
}

fn choice(v: &Value, key: &str, choices: &str) -> bool {
    v.get(key)
        .and_then(Value::as_str)
        .is_some_and(|s| choices.split_whitespace().any(|c| c == s))
}

fn strings(v: &Value) -> bool {
    v.as_array()
        .is_some_and(|a| a.iter().all(|x| x.as_str().is_some()))
}

fn hex(v: &Value, key: &str, bytes: usize) -> bool {
    v.get(key)
        .and_then(Value::as_str)
        .and_then(|s| decode_hex(s, bytes))
        .is_some()
}

fn observed(v: &Value) -> bool {
    shape(v, "source home away", "platform reader pack claims")
        && choice(v, "source", "on_screen")
        && ["platform", "reader", "pack", "claims"]
            .iter()
            .all(|k| v.get(k).is_none_or(|x| x.as_str().is_some()))
        && ["home", "away"].iter().all(|k| {
            v.get(k).is_some_and(|o| {
                shape(
                    o,
                    "handle pattern confidence_permille sightings agree",
                    "screen_side",
                ) && ["handle", "pattern"].iter().all(|n| {
                    matches!(o.get(n), Some(Value::Null))
                        || text(o, n).is_ok_and(|s| s.chars().count() <= 32)
                }) && matches!(o.get("confidence_permille"), Some(Value::Int(0..=1000)))
                    && ["sightings", "agree"]
                        .iter()
                        .all(|n| matches!(o.get(n), Some(Value::Int(0..))))
                    && (o.get("screen_side").is_none() || choice(o, "screen_side", "left right"))
            })
        })
}

fn result_shape(v: &Value) -> bool {
    shape(
        v,
        "home_score away_score quarter final_t_ms winner method",
        "final_basis final_confirmed scorebug_last notes",
    ) && ["home_score", "away_score"]
        .iter()
        .all(|k| matches!(v.get(k), Some(Value::Null | Value::Int(0..))))
        && matches!(v.get("quarter"), Some(Value::Null | Value::Int(1..)))
        && matches!(v.get("final_t_ms"), Some(Value::Int(0..)))
        && choice(v, "winner", "home away tie unknown")
        && choice(
            v,
            "method",
            "agreed_scorebug_final end_menu_read last_scorebug_read_unconfirmed",
        )
        && (v.get("final_basis").is_none()
            || choice(
                v,
                "final_basis",
                "clock_zero scorebug_gone final_screen end_menu",
            ))
        && matches!(v.get("final_confirmed"), None | Some(Value::Bool(_)))
        && v.get("notes").is_none_or(strings)
        && v.get("scorebug_last").is_none_or(|s| {
            shape(s, "home_score away_score", "quarter t_ms")
                && ["home_score", "away_score", "t_ms"]
                    .iter()
                    .all(|k| matches!(s.get(k), None | Some(Value::Int(0..))))
                && matches!(s.get("quarter"), None | Some(Value::Int(_)))
        })
}

fn challenge(c: &Value) -> bool {
    shape(
        c,
        "id role phase nonce pattern issued_ms deadline_ms result",
        "issuer",
    ) && text(c, "id").is_ok()
        && choice(c, "role", "home away")
        && choice(c, "phase", "kickoff halftime end")
        && hex(c, "nonce", 16)
        && c.get("pattern")
            .is_some_and(|p| strings(p) && p.as_array().is_some_and(|a| a.len() >= 2))
        && ["issued_ms", "deadline_ms"]
            .iter()
            .all(|k| matches!(c.get(k), Some(Value::Int(0..))))
        && matches!(c.get("issuer"), None | Some(Value::Object(_)))
        && c.get("result").is_some_and(|r| {
            matches!(r, Value::Null)
                || (matches!(r.get("ok"), Some(Value::Bool(_)))
                    && text(r, "reason").is_ok()
                    && ["pause_press_ms", "done_ms", "latency_ms"]
                        .iter()
                        .all(|k| matches!(r.get(k), None | Some(Value::Int(_) | Value::Null)))
                    && (r.get("hid_sha256").is_none() || hex(r, "hid_sha256", 32))
                    && matches!(r.get("rule"), None | Some(Value::Int(1 | 2))))
        })
}

fn checkpoint(c: &Value) -> bool {
    shape(
        c,
        "seq t_ms frames_hash input_hash prev hash referee_ts_ms referee_sig",
        "",
    ) && ["seq", "t_ms", "referee_ts_ms"]
        .iter()
        .all(|k| matches!(c.get(k), Some(Value::Int(0..))))
        && ["frames_hash", "input_hash", "prev", "hash"]
            .iter()
            .all(|k| hex(c, k, 32))
        && hex(c, "referee_sig", 64)
}

fn envelope(root: &Value) -> Result<&str, VerifyError> {
    let m = field(root, "match")?;
    let id = text(m, "match_id")?;
    let cp = field(root, "checkpoints")?;
    let agreement = field(root, "agreement")?;
    let signals = field(root, "signals")?;
    let referee = field(root, "referee")?;
    const REQUIRED: &str = "schema match result players referee challenges checkpoints agreement signals trust_tier signatures";
    if !shape(root, REQUIRED, "review")
        || text(root,"schema")? != SCHEMA || id.is_empty()
        // Frozen wire values only; neither tier establishes trust.
        || !choice(root,"trust_tier","single-\u{61}ttested dual-\u{61}ttested")
    {
        return Err(SchemaError);
    }
    if !shape(
        m,
        "match_id game platform scorebug_profile mode started_ms ended_ms",
        "observed_handles",
    ) || !["game", "platform", "scorebug_profile"]
        .iter()
        .all(|k| text(m, k).is_ok())
        || !choice(m, "mode", "single dual")
        || !["started_ms", "ended_ms"]
            .iter()
            .all(|k| matches!(m.get(k), Some(Value::Int(0..))))
        || !m.get("observed_handles").is_none_or(observed)
        || !result_shape(field(root, "result")?)
    {
        return Err(SchemaError);
    }
    if !shape(referee, "pubkey key_id key_kind", "delegation")
        || !hex(referee, "key_id", 8)
        || text(referee, "key_kind").is_err()
        || !referee.get("delegation").is_none_or(|d| {
            "type serial root_key_id delegate_pubkey scope not_before_ms not_after_ms sig"
                .split_whitespace()
                .all(|k| d.get(k).is_some())
        })
    {
        return Err(SchemaError);
    }
    if !field(root, "challenges")?
        .as_array()
        .is_some_and(|a| a.iter().all(challenge))
        || !shape(cp, "", "home away")
        || !["home", "away"].iter().all(|k| {
            cp.get(k)
                .is_none_or(|v| v.as_array().is_some_and(|a| a.iter().all(checkpoint)))
        })
        || !matches!(
            agreement.get("timelines_agree"),
            Some(Value::Bool(_) | Value::Null)
        )
        || !strings(field(agreement, "mismatches")?)
    {
        return Err(SchemaError);
    }
    if !matches!(signals, Value::Object(_)) {
        return Err(SchemaError);
    }
    if let Some(motion) = signals.get("motion_permille") {
        let Value::Object(rows) = motion else {
            return Err(SchemaError);
        };
        if !rows
            .iter()
            .all(|(_, x)| matches!(x, Value::Null | Value::Int(-1000..=1000)))
        {
            return Err(SchemaError);
        }
    }
    if let Some(r) = root.get("review") {
        let Value::Object(checks) = field(r, "checks")? else {
            return Err(SchemaError);
        };
        if !choice(r, "type", "qortime-bundle-review/v1")
            || !matches!(r.get("capture_referee"), Some(Value::Object(_)))
            || !checks
                .iter()
                .all(|(_, v)| choice(v, "state", "pass partial fail"))
        {
            return Err(SchemaError);
        }
    }
    Ok(id)
}

fn public_key(v: &Value) -> Result<[u8; 32], VerifyError> {
    decode_hex(text(v, "pubkey")?, 32)
        .and_then(|b| b.try_into().ok())
        .ok_or(BadKeyId)
}

fn check_key_id(key: &[u8; 32], entry: &Value) -> Result<(), VerifyError> {
    if text(entry, "key_id").map_err(|_| BadKeyId)? != &sha256_hex(key)[..16] {
        return Err(BadKeyId);
    }
    Ok(())
}

fn verify_signature(key: &[u8; 32], entry: &Value, payload: &[u8]) -> Result<(), VerifyError> {
    if !shape(entry, "key_id sig", "") {
        return Err(BadSignature);
    }
    check_key_id(key, entry)?;
    let bytes =
        decode_hex(text(entry, "sig").map_err(|_| BadSignature)?, 64).ok_or(BadSignature)?;
    let signature = Signature::from_slice(&bytes).map_err(|_| BadSignature)?;
    VerifyingKey::from_bytes(key)
        .map_err(|_| BadKeyId)?
        .verify_strict(payload, &signature)
        .map_err(|_| BadSignature)
}

/// Requires the referee and every roster signature, regardless of which roles
/// are pinned. Every supplied pin must match. Player pins are indexed by role.
/// `referee.delegation` is checked for field presence only, never as a pin.
/// Pass covers the envelope only: callers must check checkpoints and challenges
/// separately before assigning any match-level trust status.
pub fn verify_receipt_v0(
    json_bytes: &[u8],
    expected_referee_pubkey: Option<&[u8; 32]>,
    expected_player_pubkeys: &[(&str, [u8; 32])],
) -> Result<ReceiptSummary, VerifyError> {
    let mut root = parse_strict(json_bytes)?;
    if expected_referee_pubkey.is_none() && expected_player_pubkeys.is_empty() {
        return Err(VerifyError::NoTrustRoot);
    }
    let match_id = String::from(envelope(&root)?);
    let receipt_jcs_sha256 = sha256_hex(&canonicalize(&root));
    let Value::Object(rows) = &mut root else {
        return Err(SchemaError);
    };
    let index = rows
        .iter()
        .position(|(k, _)| k == "signatures")
        .ok_or(SchemaError)?;
    let (_, signatures) = rows.remove(index);
    if !shape(&signatures, "players referee", "") {
        return Err(SchemaError);
    }
    let payload = canonicalize(&root);
    let players = field(&root, "players")?.as_array().ok_or(SchemaError)?;
    let signed = field(&signatures, "players")?;
    if !(1..=2).contains(&players.len())
        || !matches!(signed,Value::Object(s) if s.len()==players.len())
    {
        return Err(BadSignature);
    }
    let mut roster = Vec::new();
    for player in players {
        if !shape(player, "role player_id pubkey key_kind", "")
            || !choice(player, "role", "home away")
            || !choice(player, "key_kind", "software software-file tpm")
            || text(player, "player_id").is_err()
        {
            return Err(SchemaError);
        }
        let role = text(player, "role")?;
        if roster.iter().any(|(r, _)| *r == role) {
            return Err(RoleKeyMismatch);
        }
        roster.push((role, public_key(player)?));
    }
    for pin in expected_player_pubkeys {
        if !roster.contains(pin) {
            return Err(RoleKeyMismatch);
        }
    }
    roster.sort_unstable_by_key(|(role, _)| *role == "away");
    let mut verified_signers = Vec::new();
    for (role, key) in roster {
        verify_signature(&key, signed.get(role).ok_or(BadSignature)?, &payload)?;
        verified_signers.push(String::from(role));
    }
    let referee = field(&root, "referee")?;
    let key = public_key(referee)?;
    let entry = field(&signatures, "referee")?;
    if expected_referee_pubkey.is_some_and(|pin| pin != &key) {
        return Err(RoleKeyMismatch);
    }
    check_key_id(&key, referee)?;
    verify_signature(&key, entry, &payload)?;
    verified_signers.push(String::from("referee"));
    Ok(ReceiptSummary {
        verdict: ReceiptVerdict::Pass,
        receipt_jcs_sha256,
        schema: String::from(SCHEMA),
        match_id,
        verified_signers,
        reason: None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::format;
    use ed25519_dalek::{Signer, SigningKey};

    fn key(seed: u8) -> SigningKey {
        SigningKey::from_bytes(&[seed; 32])
    }
    fn public(seed: u8) -> [u8; 32] {
        key(seed).verifying_key().to_bytes()
    }
    fn encode(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    fn body() -> String {
        r#"{
        "schema":"qor-receipt/v0",
        "match":{"match_id":"m1","game":"demo","platform":"pc","scorebug_profile":"test","mode":"single","started_ms":1,"ended_ms":2},
        "result":{"home_score":1,"away_score":0,"quarter":1,"final_t_ms":2,"winner":"home","method":"end_menu_read"},
        "players":[{"role":"home","player_id":"p","pubkey":"PLAYER","key_kind":"software"}],
        "referee":{"pubkey":"REF","key_id":"REF_ID","key_kind":"local"},
        "challenges":[],"checkpoints":{},"agreement":{"timelines_agree":null,"mismatches":[]},
        "signals":{},"trust_tier":"single-\u0061ttested"}"#
        .replace("PLAYER",&encode(&public(1))).replace("REF_ID",&sha256_hex(&public(2))[..16]).replace("REF",&encode(&public(2)))
    }

    fn signed(unsigned: &str, player_seed: u8, referee: bool) -> String {
        let msg = canonicalize(&parse_strict(unsigned.as_bytes()).unwrap());
        let sign = |id: u8, seed: u8| {
            format!(
                r#"{{"key_id":"{}","sig":"{}"}}"#,
                &sha256_hex(&public(id))[..16],
                encode(&key(seed).sign(&msg).to_bytes())
            )
        };
        let player = sign(1, player_seed);
        let official = if referee {
            sign(2, 2)
        } else {
            String::from("null")
        };
        format!(
            r#"{},"signatures":{{"players":{{"home":{player}}},"referee":{official}}}}}"#,
            unsigned.strip_suffix('}').unwrap()
        )
    }

    fn pinned(json: &str) -> Result<ReceiptSummary, VerifyError> {
        verify_receipt_v0(json.as_bytes(), Some(&public(2)), &[])
    }

    #[test]
    fn signed_envelope() {
        let json = signed(&body(), 1, true);
        let summary = pinned(&json).unwrap();
        assert_eq!(summary.verdict, ReceiptVerdict::Pass);
        assert_eq!(summary.schema, SCHEMA);
        assert_eq!(summary.match_id, "m1");
        assert_eq!(summary.verified_signers, ["home", "referee"]);
        assert_eq!(summary.reason, None);
        assert_eq!(
            summary.receipt_jcs_sha256,
            "75d4f7239ec5d6b6e4cf6a32890e4754423202fbbd0ee3525d1902bdfb7031ad"
        );
        assert_eq!(
            verify_receipt_v0(
                &canonicalize(&parse_strict(json.as_bytes()).unwrap()),
                None,
                &[("home", public(1))]
            ),
            Ok(summary)
        );
    }

    #[test]
    fn player_pin_still_requires_referee() {
        let json = signed(&body(), 1, false);
        let player_pin = |s: &str| verify_receipt_v0(s.as_bytes(), None, &[("home", public(1))]);
        assert_eq!(player_pin(&json), Err(BadSignature));
        assert_eq!(pinned(&json), Err(BadSignature));
        assert_eq!(
            player_pin(&json.replace(r#","referee":null"#, "")),
            Err(SchemaError)
        );
    }

    #[test]
    fn key_ids_are_derived_from_public_keys() {
        let wrong = "0000000000000000";
        let referee_id = &sha256_hex(&public(2))[..16];
        // Re-sign the changed body so the referee metadata check is isolated.
        let wrong_body = body().replace(referee_id, wrong);
        assert_eq!(pinned(&signed(&wrong_body, 1, true)), Err(BadKeyId));
        let json = signed(&body(), 1, true);
        let (prefix, signatures) = json.split_once(r#""signatures":"#).unwrap();
        for id in [&sha256_hex(&public(1))[..16], referee_id] {
            let changed = signatures.replace(id, wrong);
            assert_eq!(
                pinned(&format!(r#"{prefix}"signatures":{changed}"#)),
                Err(BadKeyId)
            );
        }
    }

    #[test]
    fn signatures_object_is_closed() {
        let json = signed(&body(), 1, true);
        assert_eq!(
            pinned(&json.replace(r#""signatures":{"#, r#""signatures":{"extra":0,"#)),
            Err(SchemaError)
        );
    }

    #[test]
    fn rejects_noncanonical_scalar() {
        let msg = canonicalize(&parse_strict(body().as_bytes()).unwrap());
        let mut sig = key(2).sign(&msg).to_bytes();
        let original = encode(&sig);
        // Add the Ed25519 subgroup order L to S in little-endian order.
        let order = decode_hex(
            "edd3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010",
            32,
        )
        .unwrap();
        let mut carry = 0u16;
        for (byte, add) in sig[32..].iter_mut().zip(order) {
            let sum = u16::from(*byte) + u16::from(add) + carry;
            *byte = sum as u8;
            carry = sum >> 8;
        }
        assert_eq!(
            pinned(&signed(&body(), 1, true).replace(&original, &encode(&sig))),
            Err(BadSignature)
        );
    }

    #[test]
    fn rejects_small_order_points() {
        // Identity A and R, zero S: the group equation alone is insufficient.
        let mut identity = [0u8; 32];
        identity[0] = 1;
        let mut sig = [0u8; 64];
        sig[..32].copy_from_slice(&identity);
        let entry = format!(
            r#"{{"key_id":"{}","sig":"{}"}}"#,
            &sha256_hex(&identity)[..16],
            encode(&sig)
        );
        assert_eq!(
            verify_signature(&identity, &parse_strict(entry.as_bytes()).unwrap(), b"{}"),
            Err(BadSignature)
        );
    }

    #[test]
    fn all_pins_required() {
        let json = signed(&body(), 1, true);
        assert_eq!(
            verify_receipt_v0(json.as_bytes(), None, &[]),
            Err(VerifyError::NoTrustRoot)
        );
        assert_eq!(
            verify_receipt_v0(json.as_bytes(), Some(&public(3)), &[]),
            Err(RoleKeyMismatch)
        );
        for pin in [("away", public(1)), ("home", public(3))] {
            assert_eq!(
                verify_receipt_v0(json.as_bytes(), Some(&public(2)), &[pin]),
                Err(RoleKeyMismatch)
            );
        }
    }

    #[test]
    fn signature_checks() {
        let json = signed(&body(), 1, true);
        assert_eq!(pinned(&json.replace("m1", "m2")), Err(BadSignature));
        assert_eq!(pinned(&signed(&body(), 3, true)), Err(BadSignature));
        let sig = encode(
            &key(2)
                .sign(&canonicalize(&parse_strict(body().as_bytes()).unwrap()))
                .to_bytes(),
        );
        for invalid in [
            String::from("junk"),
            String::from(&sig[..126]),
            sig.to_uppercase(),
            "f".repeat(128),
        ] {
            assert_eq!(pinned(&json.replace(&sig, &invalid)), Err(BadSignature));
        }
        assert_eq!(
            pinned(&json.replace("\"sig\":", "\"unknown\":1,\"sig\":")),
            Err(BadSignature)
        );
        assert_eq!(
            pinned(&json.replace("\"home\":{", "\"away\":{")),
            Err(BadSignature)
        );
    }

    #[test]
    fn invalid_envelopes() {
        for minimal in [
            r#"{"schema":"receipt.v0"}"#,
            r#"{"schema":"qor-receipt/v0"}"#,
            "{}",
        ] {
            assert_eq!(pinned(minimal), Err(SchemaError));
        }
        for (from, to) in [
            (SCHEMA, "receipt.v0"),
            ("m1", ""),
            ("\"signals\":{}", "\"signals\":[]"),
            ("\"challenges\":[]", "\"challenges\":[{}]"),
            ("\"checkpoints\":{}", "\"checkpoints\":{\"home\":[{}]}"),
            ("\"home_score\":1", "\"home_score\":-1"),
            ("\"signals\":{}", "\"extra\":0,\"signals\":{}"),
            (
                "\"mode\":\"single\"",
                "\"mode\":\"single\",\"observed_handles\":{}",
            ),
        ] {
            assert_eq!(
                pinned(&signed(&body().replace(from, to), 1, true)),
                Err(SchemaError),
                "{from}"
            );
        }
    }

    #[test]
    fn strict_bytes() {
        let json = signed(&body(), 1, true);
        for (input, error) in [
            (
                json.replace("\"started_ms\":1", "\"started_ms\":1.5"),
                VerifyError::FloatForbidden,
            ),
            (
                json.replace("\"started_ms\":1", "\"started_ms\":9007199254740992"),
                VerifyError::IntOutOfRange,
            ),
            (
                json.replace("\"schema\":", "\"schema\":\"qor-receipt/v0\",\"schema\":"),
                VerifyError::DuplicateKey,
            ),
            (format!("\u{feff}{json}"), VerifyError::BomForbidden),
            (format!("{json}x"), VerifyError::JsonParseError),
        ] {
            assert_eq!(pinned(&input), Err(error));
        }
    }
}
