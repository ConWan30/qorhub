//! `qor.swarm_taint.v1` Signed Swarm Taint Vectors (§5.2).
//!
//! Sender-`qor-witnessd`-signed taint vectors carried inside A2A
//! `Message.metadata` / `Artifact.metadata` under the QorLounge URI.
//! Receivers join monotonically (max tier, `allowed_readers`
//! intersection, `hop_depth` = max + 1); missing, structurally invalid,
//! unpinned-witness, or same-chain-regressed vectors quarantine the
//! message to tier `3: UNTRUSTED_EXTERNAL` with an empty reader set, so
//! routing through an uninstrumented third-party agent cannot scrub
//! taint. The five-level lattice is `qor-witnessd::mandate::
//! TAINT_LEVELS` — the same table `qor-mcp-proxy` enforces; no second
//! lattice exists here.

use crate::sod_gate::route_tainted_paths_for_sod;
use crate::{
    err, is_b64u, is_hex64, is_nonneg_int, is_nonempty_str, KeyRing, LoungeError,
    LoungeResult, PinnedKey, DECLASSIFICATION_PAYLOAD_TYPE, REJECT_DECLASSIFICATION,
    REJECT_HOP_DEPTH_REGRESSION, REJECT_SWARM_TAINT, TASK_STATE_AUTH_REQUIRED,
    TASK_STATE_COMPLETED,
};
use qor_verify_core::mandate::validate_canonical_rel_path;
use qor_verify_core::{canonicalize, sha256_hex, Value, VerdictCode};
use qor_witnessd::mandate::TAINT_LEVELS;
use qor_witnessd::tree_hash::WitnessedWriteTaint;
use std::collections::{BTreeMap, BTreeSet};

/// Quarantine tier for missing/invalid/unpinned vectors (§5.2).
pub const QUARANTINE_TIER: &str = "UNTRUSTED_EXTERNAL";

/// Marker written into `witness_sig_dsse` on derived vectors (lattice
/// joins, quarantined state): satisfies the unpadded-base64url field
/// shape but fails every envelope parse, so downstream verification
/// always rejects until a `qor-witnessd` witness re-signs the derived
/// bytes. A join must never carry forward the old signature over new
/// state.
pub const UNSIGNED_DERIVED: &str = "unsigned-derived";

/// Largest exactly representable JSON integer (`2^53 - 1`).
const SAFE_INT_MAX: i64 = 9_007_199_254_740_991;

/// Maximum accepted `hop_depth` (T-0295). Strictly below
/// [`SAFE_INT_MAX`] so that the lattice join `max(local, incoming) + 1`
/// always yields a serializable safe integer and can never overflow.
/// Committed swarm-taint vectors use `hop_depth` values of 2.
pub const MAX_HOP_DEPTH: i64 = SAFE_INT_MAX - 1;

/// Tier rank in the CaMeL five-level lattice (`None` = outside).
pub fn tier_rank(name: &str) -> Option<usize> {
    TAINT_LEVELS.iter().position(|n| *n == name)
}

const SWARM_FIELDS: [&str; 10] = [
    "schema", "max_tier", "taint_merkle_root", "reader_acl_digest",
    "allowed_readers", "hop_depth", "upstream_witness_receipt_sha256",
    "witness_did", "witness_key_id", "witness_sig_dsse",
];

/// Validate a `qor.swarm_taint.v1` vector (structural).
pub fn validate_swarm_taint(t: &Value) -> LoungeResult<()> {
    let rows = match t {
        Value::Object(r) => r,
        _ => return err(REJECT_SWARM_TAINT, "swarm taint fields must match qor.swarm_taint.v1 exactly"),
    };
    if rows.iter().any(|(k, _)| !SWARM_FIELDS.contains(&k.as_str()))
        || SWARM_FIELDS.iter().any(|k| t.get(k).is_none())
    {
        return err(
            REJECT_SWARM_TAINT,
            "swarm taint fields must match qor.swarm_taint.v1 exactly",
        );
    }
    if t.get("schema").and_then(Value::as_str) != Some("qor.swarm_taint.v1") {
        return err(REJECT_SWARM_TAINT, "schema must be qor.swarm_taint.v1");
    }
    let tier = t.get("max_tier").and_then(Value::as_str).unwrap_or("");
    if tier_rank(tier).is_none() {
        return err(REJECT_SWARM_TAINT, "max_tier outside the CaMeL five-level lattice");
    }
    for f in ["taint_merkle_root", "reader_acl_digest"] {
        if !is_hex64(t.get(f).unwrap()) {
            return err(REJECT_SWARM_TAINT, format!("{f} must be lowercase sha256 hex"));
        }
    }
    let readers = t
        .get("allowed_readers")
        .and_then(Value::as_array)
        .ok_or_else(|| {
            LoungeError::new(
                REJECT_SWARM_TAINT,
                "allowed_readers must be an array of strings",
            )
        })?;
    if !readers.iter().all(is_nonempty_str) {
        return err(REJECT_SWARM_TAINT, "allowed_readers must be an array of strings");
    }
    let uniq: BTreeSet<&str> = readers.iter().filter_map(|r| r.as_str()).collect();
    if uniq.len() != readers.len() {
        return err(REJECT_SWARM_TAINT, "allowed_readers must be unique");
    }
    if !is_nonneg_int(t.get("hop_depth").unwrap()) {
        return err(REJECT_SWARM_TAINT, "hop_depth must be a non-negative integer");
    }
    if t.get("hop_depth").and_then(Value::as_int).unwrap_or(0) > MAX_HOP_DEPTH {
        return err(
            REJECT_SWARM_TAINT,
            "hop_depth must not exceed MAX_HOP_DEPTH (SAFE_INT_MAX - 1)",
        );
    }
    let upstream = t.get("upstream_witness_receipt_sha256").unwrap();
    if !matches!(upstream, Value::Null) && !is_hex64(upstream) {
        return err(
            REJECT_SWARM_TAINT,
            "upstream_witness_receipt_sha256 must be null or sha256 hex",
        );
    }
    for f in ["witness_did", "witness_key_id"] {
        if !is_nonempty_str(t.get(f).unwrap()) {
            return err(REJECT_SWARM_TAINT, format!("{f} must be a non-empty string"));
        }
    }
    if !is_b64u(t.get("witness_sig_dsse").unwrap()) {
        return err(REJECT_SWARM_TAINT, "witness_sig_dsse must be unpadded base64url");
    }
    Ok(())
}

/// Digest binding a reader set; order-independent, domain separated.
pub fn reader_acl_digest(allowed_readers: &[String]) -> String {
    let mut sorted: Vec<String> = allowed_readers.to_vec();
    sorted.sort();
    let canon = canonicalize(&Value::Array(
        sorted.iter().map(|r| Value::String(r.clone())).collect(),
    ));
    let mut msg = Vec::with_capacity(crate::READER_ACL_DOMAIN.len() + canon.len());
    msg.extend_from_slice(crate::READER_ACL_DOMAIN);
    msg.extend_from_slice(&canon);
    sha256_hex(&msg)
}

fn readers_of(t: &Value) -> Vec<String> {
    t.get("allowed_readers")
        .and_then(Value::as_array)
        .map(|a| a.iter().filter_map(|r| r.as_str().map(str::to_string)).collect())
        .unwrap_or_default()
}

/// Monotonic lattice join of two independent branches: tier =
/// `max(local, incoming)`, readers intersect, `hop_depth` =
/// `max(local, incoming) + 1` — merging an independent branch can
/// never lower the depth either side reached. Same-chain continuation
/// is `ingest_swarm_taint` (strict advancement). The joined reader ACL
/// digest is recomputed over the intersected set.
pub fn join_swarm_taint(local: &Value, incoming: &Value) -> LoungeResult<Value> {
    validate_swarm_taint(local)?;
    validate_swarm_taint(incoming)?;
    let lt = local.get("max_tier").and_then(Value::as_str).unwrap();
    let it = incoming.get("max_tier").and_then(Value::as_str).unwrap();
    let tier = TAINT_LEVELS[tier_rank(lt).unwrap().max(tier_rank(it).unwrap())];
    let local_readers: BTreeSet<String> = readers_of(local).into_iter().collect();
    let incoming_readers: BTreeSet<String> =
        readers_of(incoming).into_iter().collect();
    let readers: Vec<String> =
        local_readers.intersection(&incoming_readers).cloned().collect();
    // Both inputs passed `validate_swarm_taint`, so each `hop_depth` is
    // within `0..=MAX_HOP_DEPTH`; `checked_add` is defense in depth so a
    // hostile `i64::MAX` can never wrap or panic in debug builds.
    let hop = local
        .get("hop_depth")
        .and_then(Value::as_int)
        .unwrap()
        .max(incoming.get("hop_depth").and_then(Value::as_int).unwrap())
        .checked_add(1)
        .filter(|h| *h <= SAFE_INT_MAX)
        .ok_or_else(|| {
            LoungeError::new(
                REJECT_SWARM_TAINT,
                "hop_depth overflow: joined hop_depth exceeds SAFE_INT_MAX",
            )
        })?;
    Ok(Value::Object(vec![
        ("schema".into(), Value::String("qor.swarm_taint.v1".into())),
        ("max_tier".into(), Value::String(tier.into())),
        (
            "taint_merkle_root".into(),
            incoming.get("taint_merkle_root").unwrap().clone(),
        ),
        (
            "reader_acl_digest".into(),
            Value::String(reader_acl_digest(&readers)),
        ),
        (
            "allowed_readers".into(),
            Value::Array(readers.iter().map(|r| Value::String(r.clone())).collect()),
        ),
        ("hop_depth".into(), Value::Int(hop)),
        (
            "upstream_witness_receipt_sha256".into(),
            incoming.get("upstream_witness_receipt_sha256").unwrap().clone(),
        ),
        (
            "witness_did".into(),
            local.get("witness_did").unwrap().clone(),
        ),
        (
            "witness_key_id".into(),
            local.get("witness_key_id").unwrap().clone(),
        ),
        // The joined body differs from what the local witness signed —
        // copying the old signature forward would forge a valid-looking
        // attestation over new state. Derived state is unsigned until a
        // witness re-signs it.
        (
            "witness_sig_dsse".into(),
            Value::String(UNSIGNED_DERIVED.into()),
        ),
    ]))
}

/// `hop_depth` must strictly advance along a delegation chain.
pub fn check_hop_depth(previous_hop_depth: i64, incoming: &Value) -> LoungeResult<()> {
    validate_swarm_taint(incoming)?;
    if previous_hop_depth < 0 {
        return err(REJECT_SWARM_TAINT, "previous hop_depth must be a non-negative integer");
    }
    let hop = incoming.get("hop_depth").and_then(Value::as_int).unwrap();
    if hop <= previous_hop_depth {
        return err(REJECT_HOP_DEPTH_REGRESSION, "hop_depth must strictly increase across hops");
    }
    Ok(())
}

/// Ingest disposition: quarantined (local state hardened) or joined.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IngestDisposition {
    Quarantined,
    Joined,
}

/// Result of `ingest_swarm_taint`.
#[derive(Debug, Clone)]
pub struct IngestOutcome {
    pub disposition: &'static str,
    pub taint: Value,
}

/// Ingest an incoming vector under A2A untrusted-metadata rules: a
/// missing vector, a structurally invalid vector, a vector signed by
/// an unpinned witness, or a same-chain `hop_depth` regression all
/// quarantine the message to `UNTRUSTED_EXTERNAL` with an empty reader
/// set — local `hop_depth` is retained (ingest can never lower it). A
/// pinned, structurally valid, strictly advancing vector joins
/// monotonically with local state.
///
/// `pinned_witness_key_ids` are the receiver-pinned `witness_key_id`
/// labels; cryptographic signature checking is
/// `verify_witness_signature` / `ingest_signed`.
pub fn ingest_swarm_taint(
    local: &Value,
    incoming: Option<&Value>,
    pinned_witness_key_ids: &[String],
) -> LoungeResult<IngestOutcome> {
    validate_swarm_taint(local)?;
    let mut quarantined = local.clone();
    let lt = local.get("max_tier").and_then(Value::as_str).unwrap();
    let qt = TAINT_LEVELS[tier_rank(lt).unwrap()
        .max(tier_rank(QUARANTINE_TIER).unwrap())];
    if let Value::Object(rows) = &mut quarantined {
        for (k, v) in rows.iter_mut() {
            match k.as_str() {
                "max_tier" => *v = Value::String(qt.into()),
                "allowed_readers" => *v = Value::Array(vec![]),
                "reader_acl_digest" => {
                    *v = Value::String(reader_acl_digest(&[]))
                }
                // Mutating tier/readers invalidates the old signature —
                // mark the quarantined state unsigned until re-signed.
                "witness_sig_dsse" => {
                    *v = Value::String(UNSIGNED_DERIVED.into())
                }
                _ => {}
            }
        }
    }
    let incoming = match incoming {
        None => {
            return Ok(IngestOutcome { disposition: "QUARANTINED", taint: quarantined })
        }
        Some(i) => i,
    };
    if validate_swarm_taint(incoming).is_err() {
        return Ok(IngestOutcome { disposition: "QUARANTINED", taint: quarantined });
    }
    let wk = incoming.get("witness_key_id").and_then(Value::as_str).unwrap_or("");
    if !pinned_witness_key_ids.iter().any(|k| k == wk) {
        return Ok(IngestOutcome { disposition: "QUARANTINED", taint: quarantined });
    }
    let prev = local.get("hop_depth").and_then(Value::as_int).unwrap();
    if check_hop_depth(prev, incoming).is_err() {
        return Ok(IngestOutcome { disposition: "QUARANTINED", taint: quarantined });
    }
    Ok(IngestOutcome {
        disposition: "JOINED",
        taint: join_swarm_taint(local, incoming)?,
    })
}

// ---------------------------------------------------------------------------
// Cryptographic witness-signature verification
// ---------------------------------------------------------------------------

/// Cryptographically verify a vector's `witness_sig_dsse`: decode the
/// `qor.dsse.v2` envelope, verify **every** presented PAE signature via
/// `pq::verify` against pinned witness keys, and only then parse the
/// payload — which must be the canonical JCS of the vector minus
/// `witness_sig_dsse`. Verification precedes payload JSON parsing.
///
/// `keys` maps `qorkey:sha256:<64hex>` keyids to pinned witness keys.
/// Returns the keyids that cryptographically verified — the caller
/// binds that signer identity to the claimed `witness_key_id` /
/// `witness_did` instead of accepting any ring member.
pub fn verify_witness_signature(
    taint: &Value,
    keys: &KeyRing,
) -> LoungeResult<BTreeSet<String>> {
    let raw_b64 = taint
        .get("witness_sig_dsse")
        .and_then(Value::as_str)
        .ok_or_else(|| {
            LoungeError::new(REJECT_SWARM_TAINT, "witness_sig_dsse missing")
        })?;
    let (payload, signers) = crate::verify_dsse_b64(
        raw_b64,
        crate::SWARM_TAINT_PAYLOAD_TYPE,
        keys,
        REJECT_SWARM_TAINT,
    )?;
    let mut body = taint.clone();
    if let Value::Object(rows) = &mut body {
        rows.retain(|(k, _)| k != "witness_sig_dsse");
    }
    if canonicalize(&body) != payload {
        return err(
            REJECT_SWARM_TAINT,
            "witness_sig_dsse payload does not bind this vector",
        );
    }
    Ok(signers)
}

/// A receiver-pinned witness identity: `witness_key_id` label → the
/// `witness_did` that must claim it and the envelope `keyid` + key
/// authorized to sign for it. Crossed identities — a valid signature
/// from another pinned witness, a borrowed label, a mismatched DID —
/// all resolve to the wrong pin and quarantine.
#[derive(Debug, Clone)]
pub struct WitnessPin {
    pub did: String,
    pub keyid: String,
    pub key: PinnedKey,
}

/// Production ingest: resolve the claimed `witness_key_id` label and
/// `witness_did` to the authorized signing key, cryptographically
/// verify the envelope under exactly that key (any mismatch, unpinned
/// label, or bad signature → quarantine), then run the structural
/// ingest. `pinned_witnesses` maps `witness_key_id` → `WitnessPin`;
/// the map keys double as the structural pinned-label set.
pub fn ingest_signed(
    local: &Value,
    incoming: Option<&Value>,
    pinned_witnesses: &BTreeMap<String, WitnessPin>,
) -> LoungeResult<IngestOutcome> {
    let pinned_ids: Vec<String> = pinned_witnesses.keys().cloned().collect();
    if let Some(inc) = incoming {
        let verified = inc
            .get("witness_key_id")
            .and_then(Value::as_str)
            .and_then(|label| pinned_witnesses.get(label))
            .filter(|pin| {
                inc.get("witness_did").and_then(Value::as_str)
                    == Some(pin.did.as_str())
            })
            .map(|pin| {
                let mut ring = KeyRing::new();
                ring.insert(pin.keyid.clone(), pin.key.clone());
                verify_witness_signature(inc, &ring).is_ok()
            })
            .unwrap_or(false);
        if !verified {
            // An unsigned, crossed-identity, or cryptographically
            // failing vector quarantines exactly like a missing one —
            // but keep local state.
            return ingest_swarm_taint(local, None, &pinned_ids);
        }
    }
    ingest_swarm_taint(local, incoming, &pinned_ids)
}

// ---------------------------------------------------------------------------
// Wave W4: Dual-plane taint-to-sandbox ingest & MERGE_AUTHORITY declassification
// ---------------------------------------------------------------------------

/// Default protected path globs that require `TASK_STATE_AUTH_REQUIRED`
/// whenever touched by tainted or unwitnessed edits.
pub const DEFAULT_PROTECTED_PATH_GLOBS: &[&str] = &[
    ".github/workflows/**",
    ".qorhub/**",
    "AGENTS.md",
    "contracts/**",
    "crates/qor-verify-core/**",
];

/// One Git-modified file observed in the PR / commit diff.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GitModifiedFile {
    pub path: String,
    pub blob_sha256: String,
}

/// Verified human `MERGE_AUTHORITY` declassification event (`qor.declassification.v1`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeclassificationEvent {
    pub approver_did: String,
    pub role: String,
    pub path: String,
    pub blob_sha256: String,
    pub products_root: String,
    pub from_tier: String,
    pub to_tier: String,
    pub reason: String,
    pub signer_keyids: BTreeSet<String>,
}

fn is_lower_hex64(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Cryptographically verifies a `qor.declassification.v1` `qor.dsse.v2`
/// envelope against pinned `MERGE_AUTHORITY` keys.
///
/// Signature checks on the PAE bytes precede payload JSON parsing. Fails
/// closed on unsigned/forged envelopes, non-`MERGE_AUTHORITY` roles,
/// quarantined `to_tier` targets, or any mismatch on `path`, `blob_sha256`,
/// or `products_root`.
///
/// Replay boundary: `qor.declassification.v1` is content-addressed to
/// `(path, blob_sha256, products_root)` rather than a commit `head_sha`;
/// commit-level `head_sha` / `tree_sha256` dual pinning is enforced at the
/// `qor.bundle.v2` layer.
pub fn verify_declassification_event(
    envelope_b64: &str,
    merge_authority_keys: &KeyRing,
    expected_path: &str,
    expected_blob_sha256: &str,
    expected_products_root: Option<&str>,
) -> LoungeResult<DeclassificationEvent> {
    if merge_authority_keys.is_empty() {
        return err(
            REJECT_DECLASSIFICATION,
            "no pinned MERGE_AUTHORITY keys configured",
        );
    }
    let (payload, signer_keyids) = crate::verify_dsse_b64(
        envelope_b64,
        DECLASSIFICATION_PAYLOAD_TYPE,
        merge_authority_keys,
        REJECT_DECLASSIFICATION,
    )?;
    let doc = qor_verify_core::parse_strict(&payload)
        .map_err(|e| LoungeError::new(REJECT_DECLASSIFICATION, format!("payload json: {e:?}")))?;
    if doc.get("schema").and_then(Value::as_str) != Some("qor.declassification.v1") {
        return err(REJECT_DECLASSIFICATION, "schema must be qor.declassification.v1");
    }
    let role = doc
        .get("role")
        .and_then(Value::as_str)
        .ok_or_else(|| LoungeError::new(REJECT_DECLASSIFICATION, "role missing"))?;
    if role != "MERGE_AUTHORITY" {
        return err(
            REJECT_DECLASSIFICATION,
            "declassification requires explicit MERGE_AUTHORITY role",
        );
    }
    let approver_did = doc
        .get("approver_did")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| LoungeError::new(REJECT_DECLASSIFICATION, "approver_did missing"))?;
    let path = doc
        .get("path")
        .and_then(Value::as_str)
        .ok_or_else(|| LoungeError::new(REJECT_DECLASSIFICATION, "path missing"))?;
    if validate_canonical_rel_path(path).is_err() || path != expected_path {
        return err(
            REJECT_DECLASSIFICATION,
            "declassification path does not match modified file",
        );
    }
    let blob_sha256 = doc
        .get("blob_sha256")
        .and_then(Value::as_str)
        .ok_or_else(|| LoungeError::new(REJECT_DECLASSIFICATION, "blob_sha256 missing"))?;
    if !is_lower_hex64(blob_sha256) || blob_sha256 != expected_blob_sha256 {
        return err(
            REJECT_DECLASSIFICATION,
            "declassification blob_sha256 does not match modified file",
        );
    }
    let products_root = doc
        .get("products_root")
        .and_then(Value::as_str)
        .ok_or_else(|| LoungeError::new(REJECT_DECLASSIFICATION, "products_root missing"))?;
    if !is_lower_hex64(products_root) {
        return err(REJECT_DECLASSIFICATION, "products_root must be 64-hex lowercase");
    }
    if let Some(exp_pr) = expected_products_root {
        if products_root != exp_pr {
            return err(
                REJECT_DECLASSIFICATION,
                "declassification products_root does not match witnessed record",
            );
        }
    }
    let from_tier = doc
        .get("from_tier")
        .and_then(Value::as_str)
        .ok_or_else(|| LoungeError::new(REJECT_DECLASSIFICATION, "from_tier missing"))?;
    let to_tier = doc
        .get("to_tier")
        .and_then(Value::as_str)
        .ok_or_else(|| LoungeError::new(REJECT_DECLASSIFICATION, "to_tier missing"))?;
    if tier_rank(from_tier).is_none() || tier_rank(to_tier).is_none() {
        return err(REJECT_DECLASSIFICATION, "unknown taint tier in declassification");
    }
    if matches!(to_tier, "UNTRUSTED_EXTERNAL" | "QUARANTINED_CONFLICT") {
        return err(
            REJECT_DECLASSIFICATION,
            "declassification to_tier cannot be a quarantine tier",
        );
    }
    let reason = doc
        .get("reason")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| LoungeError::new(REJECT_DECLASSIFICATION, "reason missing"))?;
    Ok(DeclassificationEvent {
        approver_did: approver_did.to_string(),
        role: role.to_string(),
        path: path.to_string(),
        blob_sha256: blob_sha256.to_string(),
        products_root: products_root.to_string(),
        from_tier: from_tier.to_string(),
        to_tier: to_tier.to_string(),
        reason: reason.to_string(),
        signer_keyids,
    })
}

/// Inputs for Wave W4 dual-plane cross-account taint ingest.
pub struct DualPlaneIngestRequest<'a> {
    pub local: &'a Value,
    pub incoming: Option<&'a Value>,
    pub pinned_witnesses: &'a BTreeMap<String, WitnessPin>,
    pub git_modified_files: &'a [GitModifiedFile],
    pub witnessed_taints: &'a [WitnessedWriteTaint],
    pub declassifications: &'a [String],
    pub merge_authority_keys: &'a KeyRing,
    pub protected_path_globs: &'a [String],
}

/// Result of Wave W4 dual-plane cross-account taint ingest.
#[derive(Debug, Clone, PartialEq)]
pub struct DualPlaneIngestOutcome {
    pub disposition: &'static str,
    pub verdict: VerdictCode,
    pub effective_tier: String,
    pub taint: Value,
    pub unwitnessed_paths: Vec<String>,
    pub requires_auth_paths: Vec<String>,
    pub declassified_paths: Vec<String>,
    pub task_state: &'static str,
}

fn find_valid_declassification(
    envelopes: &[String],
    merge_authority_keys: &KeyRing,
    path: &str,
    blob_sha256: &str,
    products_root: Option<&str>,
    expected_from_tier: &str,
) -> Option<DeclassificationEvent> {
    for env in envelopes {
        if let Ok(ev) = verify_declassification_event(
            env,
            merge_authority_keys,
            path,
            blob_sha256,
            products_root,
        ) {
            if ev.from_tier == expected_from_tier {
                return Some(ev);
            }
        }
    }
    None
}

/// Wave W4 dual-plane cross-account ingest:
/// 1. Runs cryptographic `ingest_signed` over the incoming `qor.swarm_taint.v1` vector.
/// 2. Reconciles every Git-modified file against kernel-witnessed
///    `(path, blob_sha256, taint_tier, products_root)` records from the verified
///    outbound `qor.dsse.v2` envelope.
/// 3. Preserves `max(local, incoming, witnessed)` monotonically across accounts.
/// 4. Deterministically downgrades any unwitnessed Git-modified file to
///    `QUARANTINE_TIER` (`UNTRUSTED_EXTERNAL`), emits `TaintedAutonomousAction`,
///    and routes protected paths to `sod_gate` (`TASK_STATE_AUTH_REQUIRED`).
/// 5. Allows declassification ONLY when an explicit, cryptographically verified
///    signed `MERGE_AUTHORITY` `qor.declassification.v1` event covers the exact
///    `(path, blob_sha256)` (and `products_root` when witnessed).
pub fn ingest_signed_dual_plane(
    req: &DualPlaneIngestRequest<'_>,
) -> LoungeResult<DualPlaneIngestOutcome> {
    let base = ingest_signed(req.local, req.incoming, req.pinned_witnesses)?;
    for f in req.git_modified_files {
        if validate_canonical_rel_path(&f.path).is_err() || !is_lower_hex64(&f.blob_sha256) {
            return err(
                REJECT_SWARM_TAINT,
                "invalid GitModifiedFile path or blob_sha256",
            );
        }
    }
    let mut witnessed_by_path: BTreeMap<&str, &WitnessedWriteTaint> = BTreeMap::new();
    for wt in req.witnessed_taints {
        if wt.validate().is_err() {
            return err(REJECT_SWARM_TAINT, "invalid WitnessedWriteTaint record");
        }
        if witnessed_by_path.insert(&wt.path, wt).is_some() {
            return err(
                REJECT_SWARM_TAINT,
                "duplicate path in witnessed_taints records",
            );
        }
    }

    let base_tier = base
        .taint
        .get("max_tier")
        .and_then(Value::as_str)
        .unwrap_or(QUARANTINE_TIER);
    let quarantine_rank = tier_rank(QUARANTINE_TIER).unwrap_or(3);
    // Non-declassified join-semilattice floor: preserves max(local, incoming)
    // and every non-declassified modified file so partial declassification
    // cannot launder unrelated taint.
    let mut non_declassified_floor = tier_rank(base_tier).unwrap_or(quarantine_rank);
    let mut max_rank = non_declassified_floor;
    let mut unwitnessed_paths = Vec::new();
    let mut declassified_paths = Vec::new();
    let mut all_tainted_declassified = !req.git_modified_files.is_empty();
    let mut declassified_target_rank: Option<usize> = None;

    for f in req.git_modified_files {
        match witnessed_by_path.get(f.path.as_str()) {
            Some(wt) if wt.blob_sha256 == f.blob_sha256 => {
                let wt_rank = tier_rank(&wt.taint_tier).unwrap_or(quarantine_rank);
                if wt_rank >= quarantine_rank {
                    if let Some(ev) = find_valid_declassification(
                        req.declassifications,
                        req.merge_authority_keys,
                        &f.path,
                        &f.blob_sha256,
                        Some(&wt.products_root),
                        &wt.taint_tier,
                    ) {
                        let target = tier_rank(&ev.to_tier).unwrap_or(quarantine_rank);
                        declassified_paths.push(f.path.clone());
                        declassified_target_rank = Some(
                            declassified_target_rank
                                .map_or(target, |cur| cur.max(target)),
                        );
                    } else {
                        all_tainted_declassified = false;
                        max_rank = max_rank.max(wt_rank);
                        non_declassified_floor = non_declassified_floor.max(wt_rank);
                    }
                } else {
                    max_rank = max_rank.max(wt_rank);
                    non_declassified_floor = non_declassified_floor.max(wt_rank);
                }
            }
            _ => {
                // Missing witnessed write record or blob digest mismatch.
                if let Some(ev) = find_valid_declassification(
                    req.declassifications,
                    req.merge_authority_keys,
                    &f.path,
                    &f.blob_sha256,
                    None,
                    QUARANTINE_TIER,
                ) {
                    let target = tier_rank(&ev.to_tier).unwrap_or(quarantine_rank);
                    declassified_paths.push(f.path.clone());
                    declassified_target_rank = Some(
                        declassified_target_rank
                            .map_or(target, |cur| cur.max(target)),
                    );
                } else {
                    all_tainted_declassified = false;
                    unwitnessed_paths.push(f.path.clone());
                    max_rank = max_rank.max(quarantine_rank);
                    non_declassified_floor = non_declassified_floor.max(quarantine_rank);
                }
            }
        }
    }

    // Preserve join-semilattice monotonicity: declassification lowers only the
    // declassified file's contribution and never drops below non_declassified_floor.
    let effective_rank = if !declassified_paths.is_empty()
        && all_tainted_declassified
        && unwitnessed_paths.is_empty()
        && base.disposition == "JOINED"
    {
        non_declassified_floor.max(declassified_target_rank.unwrap_or(max_rank))
    } else {
        max_rank
    };
    let effective_tier = TAINT_LEVELS[effective_rank].to_string();

    let mut taint = base.taint;
    if let Value::Object(rows) = &mut taint {
        for (k, v) in rows.iter_mut() {
            match k.as_str() {
                "max_tier" => *v = Value::String(effective_tier.clone()),
                "allowed_readers" if !unwitnessed_paths.is_empty() => {
                    *v = Value::Array(vec![]);
                }
                "reader_acl_digest" if !unwitnessed_paths.is_empty() => {
                    *v = Value::String(reader_acl_digest(&[]));
                }
                "witness_sig_dsse" => {
                    *v = Value::String(UNSIGNED_DERIVED.into());
                }
                _ => {}
            }
        }
    }

    let modified_paths: Vec<String> = req
        .git_modified_files
        .iter()
        .map(|f| f.path.clone())
        .collect();
    let default_globs: Vec<String> = DEFAULT_PROTECTED_PATH_GLOBS
        .iter()
        .map(|g| (*g).to_string())
        .collect();
    let globs = if req.protected_path_globs.is_empty() {
        &default_globs[..]
    } else {
        req.protected_path_globs
    };
    let sod_route = route_tainted_paths_for_sod(
        &modified_paths,
        globs,
        &effective_tier,
        &unwitnessed_paths,
    );

    let (disposition, verdict, task_state) = if !unwitnessed_paths.is_empty()
        || base.disposition == "QUARANTINED"
        || sod_route.quarantined
        || effective_rank >= quarantine_rank
    {
        (
            "QUARANTINED",
            VerdictCode::TaintedAutonomousAction,
            TASK_STATE_AUTH_REQUIRED,
        )
    } else if !declassified_paths.is_empty() && all_tainted_declassified {
        (
            "DECLASSIFIED",
            VerdictCode::CryptographicChainValidUnanchored,
            TASK_STATE_COMPLETED,
        )
    } else {
        (
            "JOINED",
            VerdictCode::CryptographicChainValidUnanchored,
            TASK_STATE_COMPLETED,
        )
    };

    Ok(DualPlaneIngestOutcome {
        disposition,
        verdict,
        effective_tier,
        taint,
        unwitnessed_paths,
        requires_auth_paths: sod_route.protected_hits,
        declassified_paths,
        task_state,
    })
}
