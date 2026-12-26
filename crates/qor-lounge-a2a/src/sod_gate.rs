//! `qor.lounge.v1` records, `qor.sod_policy.v1` policies, the
//! separation-of-duties commit gate, and the high-risk authorization
//! gate (§5.2). Mirrors `lounge_a2a_v1_ref` semantics-for-semantics;
//! `verify_governance_sig` / `check_sod_commit_signed` /
//! `verify_approval_signature` add the cryptographic layer the Python
//! reference leaves to the kernel.

use crate::{
    err, is_b64u, is_base10, is_hex64, is_nonneg_int, is_nonempty_str, KeyRing,
    LoungeError, LoungeResult, PinnedKey, ANCHOR_RAILS, REQUIRED_COMMIT_ROLES,
    REJECT_ACTION_DIGEST_MISMATCH, REJECT_APPROVAL_INVALID,
    REJECT_APPROVAL_SIGNATURE_LENGTH, REJECT_APPROVAL_SUITE,
    REJECT_ARTIFACT_MISMATCH, REJECT_DUPLICATE_ROLE, REJECT_LOUNGE_INVALID,
    REJECT_MISSING_ROLE, REJECT_POLICY_DUPLICATE_SEAT,
    REJECT_POLICY_MISSING_REQUIRED_ROLE, REJECT_POLICY_MISSING_REQUIRED_SEAT,
    REJECT_POLICY_ROOT_OVERLAP, REJECT_SEAT_IDENTITY_MISMATCH,
    REJECT_MANDATE_CHAIN, REJECT_SIGNATURE, REJECT_SOD,
    REJECT_SYBIL_ROOT_OVERLAP, REJECT_UNREGISTERED_ROOT,
    REJECT_UNREGISTERED_SEAT, ROOT_KINDS, ROLES, TASK_STATE_AUTH_REQUIRED,
    TASK_STATE_COMPLETED,
};
use qor_verify_core::{
    canonicalize, sha256_hex, AlgorithmId, Value,
};
use qor_verify_core::dsse_v2::{b64url_decode, b64url_decoded_len};
use qor_verify_core::pq;
use std::collections::{BTreeMap, BTreeSet};

/// Human-approval signature suites at the high-risk gate → expected
/// signature byte length (FIPS 204 sizes) and kernel `AlgorithmId`
/// (structural profile mirrored from the reference —
/// `verify_approval_signature` adds real crypto).
const APPROVAL_SUITES: [(&str, usize, AlgorithmId); 4] = [
    ("ml-dsa-44", 2420, AlgorithmId::MlDsa44),
    ("ml-dsa-65", 3309, AlgorithmId::MlDsa65),
    ("ml-dsa-87", 4627, AlgorithmId::MlDsa87),
    ("ml-dsa-65-ed25519", 3309 + 64, AlgorithmId::MlDsa65Ed25519Rfc10073),
];

/// Declared approval `suite` string → kernel `AlgorithmId`.
fn approval_suite_alg(suite: &str) -> Option<AlgorithmId> {
    APPROVAL_SUITES
        .iter()
        .find(|(n, _, _)| *n == suite)
        .map(|(_, _, a)| *a)
}

fn lounge_err<T>(msg: impl Into<String>) -> LoungeResult<T> {
    err(REJECT_LOUNGE_INVALID, msg)
}
fn sod_err<T>(code: &'static str, msg: impl Into<String>) -> LoungeResult<T> {
    err(code, msg)
}

// ---------------------------------------------------------------------------
// Root controllers
// ---------------------------------------------------------------------------

type RootKey<'a> = (&'a str, &'a str);

fn check_root_controller(root: &Value) -> LoungeResult<()> {
    // exact {kind, id} member set, any order
    let rows = match root {
        Value::Object(r) => r,
        _ => return lounge_err("root controller must be exactly {kind, id}"),
    };
    let mut names: Vec<&str> = rows.iter().map(|(k, _)| k.as_str()).collect();
    names.sort();
    if names != ["id", "kind"] {
        return lounge_err("root controller must be exactly {kind, id}");
    }
    let kind = root.get("kind").and_then(Value::as_str).unwrap_or("");
    if !ROOT_KINDS.contains(&kind) {
        return lounge_err("root controller kind outside the registered set");
    }
    if !is_nonempty_str(root.get("id").unwrap_or(&Value::Null)) {
        return lounge_err("root controller id must be a non-empty string");
    }
    Ok(())
}

fn root_key(root: &Value) -> RootKey<'_> {
    (
        root.get("kind").and_then(Value::as_str).unwrap_or(""),
        root.get("id").and_then(Value::as_str).unwrap_or(""),
    )
}

// ---------------------------------------------------------------------------
// qor.lounge.v1
// ---------------------------------------------------------------------------

const LOUNGE_REQUIRED: [&str; 5] = [
    "version", "role", "controller_did", "artifact_sha256", "governance_sig_dsse",
];
const LOUNGE_ALLOWED: [&str; 12] = [
    "version", "role", "controller_did", "key_id", "root_controller",
    "artifact_sha256", "builder_session_root", "witness_receipt_digest",
    "mandate_sha256", "swarm_taint", "anchor_refs", "governance_sig_dsse",
];

fn validate_embedded_taint(t: &Value) -> LoungeResult<()> {
    const REQ: [&str; 4] =
        ["max_tier", "hop_depth", "taint_merkle_root", "reader_acl_digest"];
    const OPT: [&str; 2] = ["allowed_readers", "upstream_witness_receipt_sha256"];
    let rows = match t {
        Value::Object(r) => r,
        _ => return lounge_err("swarm_taint must be an object"),
    };
    let mut names: BTreeSet<&str> = rows.iter().map(|(k, _)| k.as_str()).collect();
    for r in REQ {
        if !names.remove(r) {
            return lounge_err("embedded swarm_taint missing required field");
        }
    }
    if names.iter().any(|n| !OPT.contains(n)) {
        return lounge_err("embedded swarm_taint fields outside qor.lounge.v1");
    }
    if crate::swarm_taint::tier_rank(
        t.get("max_tier").and_then(Value::as_str).unwrap_or(""),
    )
    .is_none()
    {
        return lounge_err("embedded max_tier outside the CaMeL lattice");
    }
    if !is_nonneg_int(t.get("hop_depth").unwrap_or(&Value::Null)) {
        return lounge_err("embedded hop_depth must be a non-negative integer");
    }
    for f in ["taint_merkle_root", "reader_acl_digest"] {
        if !is_hex64(t.get(f).unwrap_or(&Value::Null)) {
            return lounge_err(format!("embedded {f} must be lowercase sha256 hex"));
        }
    }
    if let Some(readers) = t.get("allowed_readers") {
        let items = readers
            .as_array()
            .ok_or_else(|| {
                LoungeError::new(
                    REJECT_LOUNGE_INVALID,
                    "embedded allowed_readers must be an array of strings",
                )
            })?;
        if !items.iter().all(is_nonempty_str) {
            return lounge_err("embedded allowed_readers must be an array of strings");
        }
        let set: BTreeSet<&str> =
            items.iter().filter_map(|i| i.as_str()).collect();
        if set.len() != items.len() {
            return lounge_err("embedded allowed_readers must be unique");
        }
    }
    if let Some(up) = t.get("upstream_witness_receipt_sha256") {
        if !matches!(up, Value::Null) && !is_hex64(up) {
            return lounge_err("embedded upstream digest must be null or sha256 hex");
        }
    }
    Ok(())
}

fn validate_anchor_ref(r: &Value) -> LoungeResult<()> {
    const ALLOWED: [&str; 6] =
        ["rail", "origin", "leaf_index", "chain_id", "block", "epoch"];
    let rows = match r {
        Value::Object(rs) => rs,
        _ => return lounge_err("anchor_refs entries require a rail"),
    };
    if rows.iter().any(|(k, _)| !ALLOWED.contains(&k.as_str())) {
        return lounge_err("anchor_ref fields outside qor.lounge.v1");
    }
    if r.get("rail").is_none() {
        return lounge_err("anchor_refs entries require a rail");
    }
    let rail = r.get("rail").and_then(Value::as_str).unwrap_or("");
    if !ANCHOR_RAILS.contains(&rail) {
        return lounge_err("anchor rail outside the registered set");
    }
    for f in ["leaf_index", "block", "epoch"] {
        if let Some(v) = r.get(f) {
            if !is_base10(v) {
                return lounge_err(format!("anchor {f} must be a base-10 string"));
            }
        }
    }
    if let Some(v) = r.get("chain_id") {
        if !matches!(v.as_int(), Some(4689..=4691)) {
            return lounge_err("anchor chain_id outside the IoTeX set");
        }
    }
    Ok(())
}

/// Validate a `qor.lounge.v1` governance seat record (structural).
pub fn validate_lounge(obj: &Value) -> LoungeResult<()> {
    let rows = match obj {
        Value::Object(r) => r,
        _ => return lounge_err("qor.lounge.v1 object required"),
    };
    if rows.iter().any(|(k, _)| !LOUNGE_ALLOWED.contains(&k.as_str()))
        || LOUNGE_REQUIRED.iter().any(|k| obj.get(k).is_none())
    {
        return lounge_err("qor.lounge.v1 fields outside the schema");
    }
    if obj.get("version").and_then(Value::as_str) != Some("1.0") {
        return lounge_err("version must be 1.0");
    }
    let role = obj.get("role").and_then(Value::as_str).unwrap_or("");
    if !ROLES.contains(&role) {
        return lounge_err("role outside the four governance seats");
    }
    if !is_nonempty_str(obj.get("controller_did").unwrap()) {
        return lounge_err("controller_did must be a non-empty string");
    }
    if let Some(k) = obj.get("key_id") {
        if !is_nonempty_str(k) {
            return lounge_err("key_id must be a non-empty string");
        }
    }
    if let Some(rc) = obj.get("root_controller") {
        check_root_controller(rc)?;
    }
    if !is_hex64(obj.get("artifact_sha256").unwrap()) {
        return lounge_err("artifact_sha256 must be lowercase sha256 hex");
    }
    for f in ["builder_session_root", "witness_receipt_digest", "mandate_sha256"] {
        if let Some(v) = obj.get(f) {
            if !is_hex64(v) {
                return lounge_err(format!("{f} must be lowercase sha256 hex"));
            }
        }
    }
    if let Some(st) = obj.get("swarm_taint") {
        validate_embedded_taint(st)?;
    }
    if let Some(refs) = obj.get("anchor_refs") {
        let items = refs.as_array().ok_or_else(|| {
            LoungeError::new(REJECT_LOUNGE_INVALID, "anchor_refs must be an array")
        })?;
        for r in items {
            validate_anchor_ref(r)?;
        }
    }
    if !is_b64u(obj.get("governance_sig_dsse").unwrap()) {
        return lounge_err("governance_sig_dsse must be unpadded base64url");
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// qor.sod_policy.v1
// ---------------------------------------------------------------------------

const POLICY_REQUIRED: [&str; 6] = [
    "schema", "version", "extension_uri", "seats", "required_roles",
    "high_risk_path_globs",
];
const POLICY_ALLOWED: [&str; 7] = [
    "schema", "version", "extension_uri", "seats", "required_roles",
    "high_risk_path_globs", "x402_autonomous_spend_limit",
];
const SEAT_REQUIRED: [&str; 3] = ["role", "controller_did", "root_controllers"];
const SEAT_ALLOWED: [&str; 4] =
    ["role", "controller_did", "key_ids", "root_controllers"];

/// Validate a `qor.sod_policy.v1` (`.qorhub/sod-policy.json`) policy.
pub fn validate_sod_policy(policy: &Value) -> LoungeResult<()> {
    let rows = match policy {
        Value::Object(r) => r,
        _ => return lounge_err("qor.sod_policy.v1 object required"),
    };
    if rows.iter().any(|(k, _)| !POLICY_ALLOWED.contains(&k.as_str()))
        || POLICY_REQUIRED.iter().any(|k| policy.get(k).is_none())
    {
        return lounge_err("qor.sod_policy.v1 fields outside the schema");
    }
    if policy.get("schema").and_then(Value::as_str) != Some("qor.sod_policy.v1")
        || policy.get("version").and_then(Value::as_str) != Some("1.0")
    {
        return lounge_err("schema/version must be qor.sod_policy.v1 / 1.0");
    }
    if policy.get("extension_uri").and_then(Value::as_str)
        != Some(crate::EXTENSION_URI)
    {
        return lounge_err("extension_uri must be the QorLounge governance URI");
    }
    let seats = policy.get("seats").and_then(Value::as_array).ok_or_else(|| {
        LoungeError::new(REJECT_LOUNGE_INVALID, "seats must be a non-empty array")
    })?;
    if seats.is_empty() {
        return lounge_err("seats must be a non-empty array");
    }
    let mut seen_roles: BTreeSet<&str> = BTreeSet::new();
    for seat in seats {
        let srows = match seat {
            Value::Object(r) => r,
            _ => return lounge_err("seat fields outside qor.sod_policy.v1"),
        };
        if srows.iter().any(|(k, _)| !SEAT_ALLOWED.contains(&k.as_str()))
            || SEAT_REQUIRED.iter().any(|k| seat.get(k).is_none())
        {
            return lounge_err("seat fields outside qor.sod_policy.v1");
        }
        let role = seat.get("role").and_then(Value::as_str).unwrap_or("");
        if !ROLES.contains(&role) {
            return lounge_err("seat role outside the four governance seats");
        }
        if !seen_roles.insert(role) {
            return err(
                REJECT_POLICY_DUPLICATE_SEAT,
                "each governance seat registers exactly once",
            );
        }
        if !is_nonempty_str(seat.get("controller_did").unwrap()) {
            return lounge_err("seat controller_did must be a non-empty string");
        }
        let roots = seat
            .get("root_controllers")
            .and_then(Value::as_array)
            .ok_or_else(|| {
                LoungeError::new(
                    REJECT_LOUNGE_INVALID,
                    "seat root_controllers must be a non-empty array",
                )
            })?;
        if roots.is_empty() {
            return lounge_err("seat root_controllers must be a non-empty array");
        }
        for rc in roots {
            check_root_controller(rc)?;
        }
        let uniq: BTreeSet<RootKey> = roots.iter().map(root_key).collect();
        if uniq.len() != roots.len() {
            return lounge_err("seat root_controllers must be unique");
        }
        if let Some(kids) = seat.get("key_ids") {
            let items = kids.as_array().ok_or_else(|| {
                LoungeError::new(
                    REJECT_LOUNGE_INVALID,
                    "seat key_ids must be an array of strings",
                )
            })?;
            if !items.iter().all(is_nonempty_str) {
                return lounge_err("seat key_ids must be an array of strings");
            }
        }
    }
    let required = policy
        .get("required_roles")
        .and_then(Value::as_array)
        .ok_or_else(|| {
            LoungeError::new(
                REJECT_LOUNGE_INVALID,
                "required_roles must be unique governance seats",
            )
        })?;
    let req_roles: Vec<&str> =
        required.iter().filter_map(|r| r.as_str()).collect();
    if required.is_empty()
        || req_roles.len() != required.len()
        || req_roles.iter().any(|r| !ROLES.contains(r))
        || req_roles.iter().collect::<BTreeSet<_>>().len() != req_roles.len()
    {
        return lounge_err("required_roles must be unique governance seats");
    }
    // The three-role floor is not policy-optional: a policy may add
    // MERGE_AUTHORITY, but it can never drop BUILDER, WITNESS, or
    // REVIEWER. A single-role policy would let one seat self-approve.
    let missing_floor: Vec<&str> = REQUIRED_COMMIT_ROLES
        .iter()
        .copied()
        .filter(|r| !req_roles.contains(r))
        .collect();
    if !missing_floor.is_empty() {
        return err(
            REJECT_POLICY_MISSING_REQUIRED_ROLE,
            format!(
                "required_roles must include BUILDER, WITNESS and REVIEWER; \
                 missing {}",
                missing_floor.join(", ")
            ),
        );
    }
    let missing_seats: Vec<&str> = req_roles
        .iter()
        .copied()
        .filter(|r| !seen_roles.contains(r))
        .collect();
    if !missing_seats.is_empty() {
        return err(
            REJECT_POLICY_MISSING_REQUIRED_SEAT,
            format!(
                "no registered seat for required role(s): {}",
                missing_seats.join(", ")
            ),
        );
    }
    let globs = policy
        .get("high_risk_path_globs")
        .and_then(Value::as_array)
        .ok_or_else(|| {
            LoungeError::new(
                REJECT_LOUNGE_INVALID,
                "high_risk_path_globs must be an array of glob strings",
            )
        })?;
    if !globs.iter().all(is_nonempty_str) {
        return lounge_err("high_risk_path_globs must be an array of glob strings");
    }
    if let Some(limit) = policy.get("x402_autonomous_spend_limit") {
        const LFIELDS: [&str; 4] =
            ["network", "asset", "max_per_call_atomic", "max_session_atomic"];
        let lrows = match limit {
            Value::Object(r) => r,
            _ => {
                return lounge_err(
                    "x402_autonomous_spend_limit fields outside the schema",
                )
            }
        };
        if lrows.iter().any(|(k, _)| !LFIELDS.contains(&k.as_str()))
            || LFIELDS.iter().any(|k| limit.get(k).is_none())
        {
            return lounge_err("x402_autonomous_spend_limit fields outside the schema");
        }
        for f in ["max_per_call_atomic", "max_session_atomic"] {
            if !is_base10(limit.get(f).unwrap()) {
                return lounge_err("x402 limits must be base-10 atomic strings");
            }
        }
    }
    check_policy_root_overlap(policy)
}

/// Root controller identities MUST NOT overlap across seats.
pub fn check_policy_root_overlap(policy: &Value) -> LoungeResult<()> {
    let mut owner: BTreeMap<RootKey, &str> = BTreeMap::new();
    let seats = policy
        .get("seats")
        .and_then(Value::as_array)
        .ok_or_else(|| {
            LoungeError::new(REJECT_LOUNGE_INVALID, "seats must be an array")
        })?;
    for seat in seats {
        let role = seat.get("role").and_then(Value::as_str).unwrap_or("");
        let roots = seat
            .get("root_controllers")
            .and_then(Value::as_array)
            .ok_or_else(|| {
                LoungeError::new(
                    REJECT_LOUNGE_INVALID,
                    "seat root_controllers must be an array",
                )
            })?;
        for rc in roots {
            let key = root_key(rc);
            if let Some(prev) = owner.get(&key) {
                if *prev != role {
                    return err(
                        REJECT_POLICY_ROOT_OVERLAP,
                        format!(
                            "root controller identity registered to two seats: \
                             {prev} and {role}"
                        ),
                    );
                }
            }
            owner.insert(key, role);
        }
    }
    Ok(())
}

fn seat_for<'a>(policy: &'a Value, role: &str) -> Option<&'a Value> {
    policy
        .get("seats")?
        .as_array()?
        .iter()
        .find(|s| s.get("role").and_then(Value::as_str) == Some(role))
}

// ---------------------------------------------------------------------------
// SoD commit gate (§5.2)
// ---------------------------------------------------------------------------

/// Outcome of a satisfied commit gate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SodCommit {
    pub state: &'static str,
    pub artifact_sha256: String,
    pub roles: Vec<String>,
}

/// Structural SoD commit gate on a governed transition into
/// `TASK_STATE_COMPLETED`. One seat record per required role, every
/// record bound to the identical `artifact_sha256`, `controller_did` +
/// root controller matching the registered seat, and pairwise
/// non-overlapping root controller identities — Sybil key-splitting is
/// rejected by root identity, never `key_id` inequality alone.
///
/// This checks structure and registration only; the production gate is
/// `check_sod_commit_signed`, which additionally requires each record's
/// `governance_sig_dsse` envelope to cryptographically verify.
pub fn check_sod_commit(
    records: &[Value],
    policy: &Value,
    artifact_sha256: &str,
) -> LoungeResult<SodCommit> {
    validate_sod_policy(policy)?;
    if !is_hex64(&Value::String(artifact_sha256.to_string())) {
        return sod_err(REJECT_SOD, "artifact_sha256 must be lowercase sha256 hex");
    }
    if records.is_empty() {
        return sod_err(REJECT_MISSING_ROLE, "no seat records presented");
    }
    let mut by_role: Vec<(&str, &Value)> = Vec::new();
    for record in records {
        validate_lounge(record)?;
        let role = record.get("role").and_then(Value::as_str).unwrap_or("");
        if by_role.iter().any(|(r, _)| *r == role) {
            return sod_err(
                REJECT_DUPLICATE_ROLE,
                format!("two seat records for {role}"),
            );
        }
        by_role.push((role, record));
    }
    let required = policy
        .get("required_roles")
        .and_then(Value::as_array)
        .unwrap();
    for r in required {
        let role = r.as_str().unwrap_or("");
        if !by_role.iter().any(|(br, _)| *br == role) {
            return sod_err(
                REJECT_MISSING_ROLE,
                format!("required seat {role} has no record"),
            );
        }
    }
    let mut roots_seen: BTreeMap<RootKey, &str> = BTreeMap::new();
    for (role, record) in &by_role {
        if record.get("artifact_sha256").and_then(Value::as_str)
            != Some(artifact_sha256)
        {
            return sod_err(
                REJECT_ARTIFACT_MISMATCH,
                format!("{role} record bound to a different artifact_sha256"),
            );
        }
        let seat = seat_for(policy, role).ok_or_else(|| {
            LoungeError::new(
                REJECT_UNREGISTERED_SEAT,
                format!("{role} is not registered in the SoD policy"),
            )
        })?;
        if record.get("controller_did").and_then(Value::as_str)
            != seat.get("controller_did").and_then(Value::as_str)
        {
            return sod_err(
                REJECT_SEAT_IDENTITY_MISMATCH,
                format!("{role} controller_did does not match the registered seat"),
            );
        }
        let registered: BTreeSet<RootKey> = seat
            .get("root_controllers")
            .and_then(Value::as_array)
            .unwrap()
            .iter()
            .map(root_key)
            .collect();
        let presented = record.get("root_controller").ok_or_else(|| {
            LoungeError::new(
                REJECT_UNREGISTERED_ROOT,
                format!("{role} root controller is not registered for the seat"),
            )
        })?;
        let key = root_key(presented);
        if !registered.contains(&key) {
            return sod_err(
                REJECT_UNREGISTERED_ROOT,
                format!("{role} root controller is not registered for the seat"),
            );
        }
        if let Some(prev) = roots_seen.get(&key) {
            return sod_err(
                REJECT_SYBIL_ROOT_OVERLAP,
                format!(
                    "{prev} and {role} share one root controller identity \
                     (Sybil key-splitting)"
                ),
            );
        }
        roots_seen.insert(key, role);
    }
    let mut roles: Vec<String> = by_role.iter().map(|(r, _)| r.to_string()).collect();
    roles.sort();
    Ok(SodCommit {
        state: TASK_STATE_COMPLETED,
        artifact_sha256: artifact_sha256.to_string(),
        roles,
    })
}

// ---------------------------------------------------------------------------
// Cryptographic seat-record verification (`qor.dsse.v2` envelopes)
// ---------------------------------------------------------------------------

/// Cryptographically verify one seat record's `governance_sig_dsse`:
/// decode the `qor.dsse.v2` envelope, verify **every** presented PAE
/// signature via `pq::verify` against pinned keys, and only then parse
/// the payload — which must be the canonical JCS of the record minus
/// `governance_sig_dsse`. Verification precedes payload JSON parsing.
///
/// `keys` maps `qorkey:sha256:<64hex>` keyids to pinned public keys; a
/// signature whose keyid is not in the ring fails closed. Returns the
/// set of keyids that cryptographically verified — the caller binds
/// that signer identity to the seat's registered `key_ids`.
pub fn verify_governance_sig(
    record: &Value,
    keys: &KeyRing,
) -> LoungeResult<BTreeSet<String>> {
    let raw_b64 = record
        .get("governance_sig_dsse")
        .and_then(Value::as_str)
        .ok_or_else(|| {
            LoungeError::new(REJECT_SOD, "governance_sig_dsse missing")
        })?;
    let (payload, signers) = crate::verify_dsse_b64(
        raw_b64,
        crate::LOUNGE_PAYLOAD_TYPE,
        keys,
        REJECT_SOD,
    )?;
    // The signed payload must be the canonical JCS of this record minus
    // `governance_sig_dsse` — the attestation binds exactly these bytes.
    let mut body = record.clone();
    if let Value::Object(rows) = &mut body {
        rows.retain(|(k, _)| k != "governance_sig_dsse");
    }
    if canonicalize(&body) != payload {
        return err(
            REJECT_SOD,
            "governance_sig_dsse payload does not bind this seat record",
        );
    }
    Ok(signers)
}

/// The production gate: structural `check_sod_commit` plus
/// cryptographic `governance_sig_dsse` verification per presented
/// record, bound to the seat that claimed it. Every verified signer
/// keyid must be authorized by that seat's registered `key_ids` —
/// a signature that verifies under another seat's key, or any key the
/// seat did not register, rejects with `REJECT_SEAT_IDENTITY_MISMATCH`.
/// One signer keyid may never attest for two seats — a shared signing
/// key cannot establish independent signers, so reuse rejects with
/// `REJECT_SOD`. When a record declares `key_id`, that key must be one
/// of the verified signers (not merely registered).
///
/// Disjointness is enforced on **verified key material**, not keyid
/// strings: two distinct keyids that alias the same `(alg, public_key)`
/// resolve to one `pq::key_thumbprint`, so a registry that pins one key
/// under two IDs can never satisfy two seats.
///
/// `keys` pins `qorkey:sha256:` keyids → public keys (e.g. from the
/// seat `key_ids` registry mapping).
pub fn check_sod_commit_signed(
    records: &[Value],
    policy: &Value,
    artifact_sha256: &str,
    keys: &KeyRing,
) -> LoungeResult<SodCommit> {
    let out = check_sod_commit(records, policy, artifact_sha256)?;
    let mut signer_owner: BTreeMap<String, &str> = BTreeMap::new();
    let mut key_owner: BTreeMap<[u8; 32], &str> = BTreeMap::new();
    for record in records {
        let role = record.get("role").and_then(Value::as_str).unwrap_or("");
        let seat = seat_for(policy, role).expect("check_sod_commit registered");
        let authorized: BTreeSet<&str> = seat
            .get("key_ids")
            .and_then(Value::as_array)
            .map(|a| a.iter().filter_map(|k| k.as_str()).collect())
            .unwrap_or_default();
        let signers = verify_governance_sig(record, keys)?;
        for kid in &signers {
            if !authorized.contains(kid.as_str()) {
                return sod_err(
                    REJECT_SEAT_IDENTITY_MISMATCH,
                    format!(
                        "{role} signer keyid is not authorized by the \
                         seat's registered key_ids"
                    ),
                );
            }
            if let Some(prev) = signer_owner.get(kid) {
                return sod_err(
                    REJECT_SOD,
                    format!(
                        "signer {kid} attested for both {prev} and {role}: \
                         one key cannot establish two seats"
                    ),
                );
            }
            signer_owner.insert(kid.clone(), role);
            // Cross-seat disjointness on verified key material: the pin
            // that cryptographically verified this signature resolves
            // to a canonical thumbprint, so distinct keyids aliasing one
            // public key cannot satisfy two seats. `pq::verify` already
            // ran on this `(alg, pk)`, so the thumbprint cannot fail.
            let pin = keys.get(kid).expect("verified signer is pinned");
            let tp = pq::key_thumbprint(pin.alg, &pin.public_key)
                .expect("verified pin satisfies thumbprint preconditions");
            match key_owner.get(&tp) {
                Some(prev) if *prev != role => {
                    return sod_err(
                        REJECT_SOD,
                        format!(
                            "signer {kid} shares verified key material with \
                             {prev}: aliased key_ids cannot establish two seats"
                        ),
                    );
                }
                _ => {
                    key_owner.insert(tp, role);
                }
            }
        }
        if let Some(kid_field) = record.get("key_id").and_then(Value::as_str) {
            if !signers.contains(kid_field) {
                return sod_err(
                    REJECT_SEAT_IDENTITY_MISMATCH,
                    format!(
                        "{role} key_id {kid_field} is not a verified \
                         signer of this record"
                    ),
                );
            }
        }
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// High-risk gate (§5.2)
// ---------------------------------------------------------------------------

/// Domain-separated digest of the exact action bytes under review.
pub fn action_digest(action: &Value) -> LoungeResult<String> {
    if !matches!(action, Value::Object(_)) {
        return lounge_err("action must be an object");
    }
    let mut msg = Vec::with_capacity(crate::ACTION_DIGEST_DOMAIN.len() + 128);
    msg.extend_from_slice(crate::ACTION_DIGEST_DOMAIN);
    msg.extend_from_slice(&canonicalize(action));
    Ok(sha256_hex(&msg))
}

/// Match a repo-relative POSIX path against a `qor.sod_policy.v1`
/// high-risk glob — the defined semantics: `*`/`?` never cross `/`;
/// `**` as a whole segment matches zero or more whole segments (a
/// leading `**/` also matches at the repository root; a trailing `/**`
/// matches everything beneath the directory at any depth); every
/// wildcard matches LF/CR inside a segment; case-sensitive, anchored.
pub fn path_glob_match(path: &str, pattern: &str) -> bool {
    let path = path.strip_prefix("./").unwrap_or(path);
    let pattern = pattern.strip_prefix("./").unwrap_or(pattern);
    let p_segs: Vec<&str> = path.split('/').collect();
    let g_segs: Vec<&str> = pattern.split('/').collect();
    match_at(&p_segs, &g_segs)
}

/// Segment-level matcher, evaluated bottom-up as dynamic programming
/// over suffixes instead of the recursive backtracking definition:
///
/// - no pattern segments left: matches only when no path segments
///   remain;
/// - a trailing `**` segment matches every remaining path suffix
///   (the directory itself and all beneath it);
/// - a leading/middle `**` matches zero or more whole segments, i.e.
///   the remainder of the pattern matches the path suffix starting at
///   some segment `k >= i`;
/// - any other pattern segment matches exactly one path segment
///   (`seg_match`) and advances both sides by one.
///
/// Only two DP rows (reused across pattern segments) are kept, so the
/// matcher runs in polynomial time with `O(path segments)` scratch memory and
/// never recurses — adversarial inputs such as many `**` segments
/// followed by a mismatching literal cannot trigger exponential
/// backtracking or unbounded stack growth.
fn match_at(p_segs: &[&str], g_segs: &[&str]) -> bool {
    let n = p_segs.len();
    // next[i] = "p_segs[i..] matches the pattern segments after j".
    // Pattern suffix with no segments: only the empty path suffix.
    let mut next = vec![false; n + 1];
    let mut cur = vec![false; n + 1];
    next[n] = true;
    for j in (0..g_segs.len()).rev() {
        cur.fill(false);
        if g_segs[j] == "**" {
            if j + 1 == g_segs.len() {
                // Trailing `**`: the directory itself and all beneath it
                // — equivalent to `(?:/[\s\S]*)?` on the remainder.
                cur.fill(true);
            } else {
                // Leading/middle `**`: zero or more whole segments.
                // cur[i] = OR of next[k] for k in i..=n (suffix OR).
                let mut any = false;
                for i in (0..=n).rev() {
                    any |= next[i];
                    cur[i] = any;
                }
            }
        } else {
            for i in 0..n {
                cur[i] = next[i + 1] && seg_match(g_segs[j], p_segs[i]);
            }
            // cur[n] stays false: a literal segment needs a path segment.
        }
        std::mem::swap(&mut next, &mut cur);
    }
    next[0]
}

/// One path segment: `*` = any run of chars, `?` = exactly one char.
/// Segments never contain `/` by construction; LF/CR match like any char.
///
/// Evaluated as bottom-up dynamic programming over suffixes with two
/// rolling rows (`O(segment chars)` scratch memory, `O(pattern chars *
/// segment chars)` time, no recursion), so repeated `*` followed by a
/// mismatching literal stays polynomial instead of backtracking
/// exponentially.
fn seg_match(pattern: &str, seg: &str) -> bool {
    let pat: Vec<char> = pattern.chars().collect();
    let s: Vec<char> = seg.chars().collect();
    let m = s.len();
    // next[j] = "s[j..] matches the pattern chars after i".
    let mut next = vec![false; m + 1];
    let mut cur = vec![false; m + 1];
    next[m] = true;
    for i in (0..pat.len()).rev() {
        cur.fill(false);
        match pat[i] {
            '*' => {
                // `*` matches any run (including empty): either the
                // rest of the pattern matches here, or `*` absorbs one
                // more char.
                cur[m] = next[m];
                for j in (0..m).rev() {
                    cur[j] = next[j] || cur[j + 1];
                }
            }
            '?' => {
                cur[..m].copy_from_slice(&next[1..=m]);
            }
            c => {
                for j in 0..m {
                    cur[j] = s[j] == c && next[j + 1];
                }
            }
        }
        std::mem::swap(&mut next, &mut cur);
    }
    next[0]
}

/// Whether `action` touches a high-risk path or exceeds the x402
/// autonomous per-call spend limit.
pub fn is_high_risk(action: &Value, policy: &Value) -> LoungeResult<bool> {
    validate_sod_policy(policy)?;
    let paths = action.get("paths");
    if let Some(pv) = paths {
        // `paths` is always an array of non-empty path strings; a scalar
        // string, a non-string entry, or an empty path is malformed and
        // rejected before any risk classification — never silently
        // iterated or skipped.
        let items = pv.as_array().ok_or_else(|| {
            LoungeError::new(
                REJECT_LOUNGE_INVALID,
                "action paths must be an array of non-empty path strings",
            )
        })?;
        if !items.iter().all(is_nonempty_str) {
            return lounge_err(
                "action paths must be an array of non-empty path strings",
            );
        }
        for item in items {
            let path = item.as_str().unwrap();
            for glob in policy
                .get("high_risk_path_globs")
                .and_then(Value::as_array)
                .unwrap()
            {
                if path_glob_match(path, glob.as_str().unwrap()) {
                    return Ok(true);
                }
            }
        }
    }
    let limit = policy.get("x402_autonomous_spend_limit");
    if let (Some(spend), Some(limit)) =
        (action.get("x402_spend_atomic"), limit)
    {
        if !is_base10(spend) {
            return lounge_err("x402_spend_atomic must be a base-10 atomic string");
        }
        // Canonical base-10 strings compare exactly by length then
        // lexicographic order (arbitrary precision, like the reference's
        // `int()` — no fixed-width overflow).
        let spend = spend.as_str().unwrap();
        let cap = limit
            .get("max_per_call_atomic")
            .and_then(Value::as_str)
            .unwrap();
        if base10_gt(spend, cap) {
            return Ok(true);
        }
    }
    Ok(false)
}

/// `a > b` for canonical base-10 strings (no leading zeros).
fn base10_gt(a: &str, b: &str) -> bool {
    a.len() > b.len() || (a.len() == b.len() && a > b)
}

/// Outcome of the high-risk authorization gate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HighRiskOutcome {
    pub state: &'static str,
    pub action_digest: String,
    pub high_risk: bool,
}

/// Pause high-risk actions in `TASK_STATE_AUTH_REQUIRED` until an
/// out-of-band human post-quantum approval covers the exact
/// domain-separated `action_digest`. Non-high-risk actions pass.
///
/// This is the structural profile (suite + exact-bytes + signature
/// length); `verify_approval_signature` adds the real PQ signature
/// check for a presented approval.
pub fn check_high_risk_gate(
    action: &Value,
    policy: &Value,
    approval: Option<&Value>,
) -> LoungeResult<HighRiskOutcome> {
    validate_sod_policy(policy)?;
    let digest = action_digest(action)?;
    if !is_high_risk(action, policy)? {
        return Ok(HighRiskOutcome {
            state: TASK_STATE_COMPLETED,
            action_digest: digest,
            high_risk: false,
        });
    }
    let approval = match approval {
        None => {
            return Ok(HighRiskOutcome {
                state: TASK_STATE_AUTH_REQUIRED,
                action_digest: digest,
                high_risk: true,
            })
        }
        Some(a) => a,
    };
    const FIELDS: [&str; 4] =
        ["action_digest", "approver_did", "suite", "signature_b64u"];
    let rows = match approval {
        Value::Object(r) => r,
        _ => {
            return err(
                REJECT_APPROVAL_INVALID,
                "approval fields outside the high-risk gate profile",
            )
        }
    };
    let mut names: BTreeSet<&str> = rows.iter().map(|(k, _)| k.as_str()).collect();
    if names.len() != 4 || FIELDS.iter().any(|f| !names.remove(f)) {
        return err(
            REJECT_APPROVAL_INVALID,
            "approval fields outside the high-risk gate profile",
        );
    }
    if approval.get("action_digest").and_then(Value::as_str) != Some(digest.as_str())
    {
        return err(
            REJECT_ACTION_DIGEST_MISMATCH,
            "human approval covers different bytes than the action",
        );
    }
    let suite = approval.get("suite").and_then(Value::as_str).unwrap_or("");
    let want_len = APPROVAL_SUITES
        .iter()
        .find(|(n, _, _)| *n == suite)
        .map(|(_, l, _)| *l);
    let want_len = match want_len {
        None => {
            return err(
                REJECT_APPROVAL_SUITE,
                "approval suite outside the post-quantum set",
            )
        }
        Some(l) => l,
    };
    if !is_nonempty_str(approval.get("approver_did").unwrap()) {
        return err(REJECT_APPROVAL_INVALID, "approver_did must be a non-empty string");
    }
    let sig_b64 = approval.get("signature_b64u").unwrap();
    if !is_b64u(sig_b64) {
        return err(REJECT_APPROVAL_INVALID, "signature_b64u must be unpadded base64url");
    }
    let slen = b64url_decoded_len(sig_b64.as_str().unwrap().as_bytes())
        .map_err(|e| LoungeError::new(REJECT_APPROVAL_INVALID, format!("sig b64: {e:?}")))?;
    let mut raw = vec![0u8; slen];
    let n = b64url_decode(sig_b64.as_str().unwrap().as_bytes(), &mut raw)
        .map_err(|e| LoungeError::new(REJECT_APPROVAL_INVALID, format!("sig b64: {e:?}")))?;
    raw.truncate(n);
    if raw.len() != want_len {
        return err(
            REJECT_APPROVAL_SIGNATURE_LENGTH,
            "approval signature length does not match its suite",
        );
    }
    Ok(HighRiskOutcome {
        state: TASK_STATE_COMPLETED,
        action_digest: digest,
        high_risk: true,
    })
}

/// Cryptographically verify a human approval against a trusted
/// approver's pinned key: `pq::verify` over the `action_digest`
/// hex-string bytes (the exact bytes presented for out-of-band
/// approval). The approval's declared `suite` must be a permitted PQ
/// suite **and** match the pinned key's algorithm — a caller-selected
/// `alg`/`key` pair that ignores the declared suite is never accepted.
pub fn verify_approval_signature(
    approval: &Value,
    action: &Value,
    pinned: &PinnedKey,
) -> LoungeResult<()> {
    let digest = action_digest(action)?;
    if approval.get("action_digest").and_then(Value::as_str)
        != Some(digest.as_str())
    {
        return err(
            REJECT_ACTION_DIGEST_MISMATCH,
            "human approval covers different bytes than the action",
        );
    }
    let suite = approval.get("suite").and_then(Value::as_str).unwrap_or("");
    let alg = approval_suite_alg(suite).ok_or_else(|| {
        LoungeError::new(
            REJECT_APPROVAL_SUITE,
            "approval suite outside the post-quantum set",
        )
    })?;
    if pinned.alg != alg {
        return err(
            REJECT_APPROVAL_SUITE,
            "approval suite does not match the approver's pinned key",
        );
    }
    let sig_b64 = approval
        .get("signature_b64u")
        .and_then(Value::as_str)
        .ok_or_else(|| {
            LoungeError::new(REJECT_APPROVAL_INVALID, "signature_b64u missing")
        })?;
    let slen = b64url_decoded_len(sig_b64.as_bytes())
        .map_err(|e| LoungeError::new(REJECT_APPROVAL_INVALID, format!("sig: {e:?}")))?;
    let mut sig = vec![0u8; slen];
    let n = b64url_decode(sig_b64.as_bytes(), &mut sig)
        .map_err(|e| LoungeError::new(REJECT_APPROVAL_INVALID, format!("sig: {e:?}")))?;
    sig.truncate(n);
    pq::verify(pinned.alg, &pinned.public_key, digest.as_bytes(), b"", &sig)
        .map_err(|_| LoungeError::new(REJECT_SIGNATURE, "approval signature check failed"))
}

/// The production completion gate: `check_high_risk_gate` structural +
/// length checks first, then — only for a high-risk action carrying an
/// approval — `approver_did` is resolved to a trusted human approver's
/// pinned key and the signature cryptographically verified over the
/// exact `action_digest` bytes. An untrusted DID, a suite/key
/// mismatch, or a failing signature never issues completion.
///
/// `approvers` pins trusted human `approver_did`s → keys; callers
/// populate it from their own trust root, never from the evidence.
/// Structural-only outcomes (`AUTH_REQUIRED`, non-high-risk pass) are
/// returned unchanged by `check_high_risk_gate`.
pub fn check_high_risk_gate_signed(
    action: &Value,
    policy: &Value,
    approval: Option<&Value>,
    approvers: &BTreeMap<String, PinnedKey>,
) -> LoungeResult<HighRiskOutcome> {
    let out = check_high_risk_gate(action, policy, approval)?;
    let approval = match approval {
        Some(a) if out.high_risk && out.state == TASK_STATE_COMPLETED => a,
        _ => return Ok(out),
    };
    let did = approval
        .get("approver_did")
        .and_then(Value::as_str)
        .unwrap_or("");
    let pinned = approvers.get(did).ok_or_else(|| {
        LoungeError::new(
            REJECT_APPROVAL_INVALID,
            "approver_did is not a trusted human approver",
        )
    })?;
    verify_approval_signature(approval, action, pinned)?;
    Ok(out)
}

/// Additive Wave W1 filesystem-only dual-pinned `(head_sha, tree_sha256)`
/// verification against a local workspace root using `qor_witnessd::tree_hash`.
///
/// This validates `head_sha` syntax and compares the live workspace directory's
/// direct-FD Merkle root against `expected_tree_sha256`; Git commit-to-tree
/// object binding is verified separately at the Git transport / repository layer.
pub fn verify_dual_pinned_workspace(
    head_sha: &str,
    expected_tree_sha256: &str,
    workspace_root: &std::path::Path,
) -> LoungeResult<qor_witnessd::tree_hash::DualPinnedTree> {
    let measured = qor_witnessd::tree_hash::dual_pin_workspace(head_sha, workspace_root)
        .map_err(|e| LoungeError::new(REJECT_ARTIFACT_MISMATCH, format!("dual-pin failed: {e}")))?;
    if measured.tree_sha256 != expected_tree_sha256 {
        return Err(LoungeError::new(
            REJECT_ARTIFACT_MISMATCH,
            format!(
                "tree_sha256 mismatch: expected {expected_tree_sha256}, measured {}",
                measured.tree_sha256
            ),
        ));
    }
    Ok(measured)
}

// ---------------------------------------------------------------------------
// Wave W3: Full `parent_mandate_sha256` chain replay against PR diff paths
// ---------------------------------------------------------------------------

/// Replay the entire `parent_mandate_sha256` delegation chain from root to
/// leaf via `qor_verify_core::mandate::replay_mandate_chain_against_paths`,
/// verify that the `BUILDER` seat record's `mandate_sha256` binds the leaf
/// mandate digest, and verify every PR diff path is permitted by the
/// attenuated chain with zero hard-denied path violations.
pub fn verify_mandate_chain_for_sod(
    records: &[Value],
    mandate_chain: &[Value],
    pr_diff_paths: &[&str],
) -> LoungeResult<qor_verify_core::OwnedMandate> {
    let leaf = qor_verify_core::mandate::replay_mandate_chain_against_paths(
        mandate_chain,
        pr_diff_paths,
    )
    .map_err(|e| {
        LoungeError::new(
            REJECT_MANDATE_CHAIN,
            format!("mandate chain replay failed: {}", e.code()),
        )
    })?;

    // Bind BUILDER's declared `mandate_sha256` to the replayed leaf mandate.
    let builder = records
        .iter()
        .find(|r| r.get("role").and_then(Value::as_str) == Some("BUILDER"))
        .ok_or_else(|| {
            LoungeError::new(REJECT_MISSING_ROLE, "BUILDER record missing for mandate binding")
        })?;
    // Verify root issuer authority is a non-empty DID.
    if !leaf.issuer_did.starts_with("did:") || leaf.issuer_did.len() <= 4 {
        return sod_err(
            REJECT_MANDATE_CHAIN,
            "mandate issuer_did must be a valid non-empty DID",
        );
    }
    // Bind leaf audience_agent_did to BUILDER seat's controller_did.
    let builder_did = builder
        .get("controller_did")
        .and_then(Value::as_str)
        .unwrap_or("");
    if leaf.audience_agent_did != builder_did {
        return sod_err(
            REJECT_MANDATE_CHAIN,
            "leaf mandate audience_agent_did does not match BUILDER controller_did",
        );
    }
    match builder.get("mandate_sha256").and_then(Value::as_str) {
        Some(h) if h == leaf.canonical_sha256 => Ok(leaf),
        _ => sod_err(
            REJECT_MANDATE_CHAIN,
            "BUILDER record mandate_sha256 does not match replayed leaf mandate digest",
        ),
    }
}

/// Structural SoD commit gate (`check_sod_commit`) plus full
/// `parent_mandate_sha256` chain replay against `pr_diff_paths`.
/// Rejects fail-closed if any hop widens capabilities, fails to decrement
/// `max_hop_depth`, allows deletion, violates hard-denied paths
/// (`.github/workflows/**`, `.qorhub/**`, `AGENTS.md`), or if any PR diff
/// path lies outside the attenuated mandate chain.
pub fn check_sod_commit_with_mandate_chain(
    records: &[Value],
    policy: &Value,
    artifact_sha256: &str,
    mandate_chain: &[Value],
    pr_diff_paths: &[&str],
) -> LoungeResult<SodCommit> {
    let out = check_sod_commit(records, policy, artifact_sha256)?;
    verify_mandate_chain_for_sod(records, mandate_chain, pr_diff_paths)?;
    Ok(out)
}

/// Production signed SoD commit gate (`check_sod_commit_signed`) plus full
/// `parent_mandate_sha256` chain replay against `pr_diff_paths`.
pub fn check_sod_commit_signed_with_mandate_chain(
    records: &[Value],
    policy: &Value,
    artifact_sha256: &str,
    keys: &KeyRing,
    mandate_chain: &[Value],
    pr_diff_paths: &[&str],
) -> LoungeResult<SodCommit> {
    let out = check_sod_commit_signed(records, policy, artifact_sha256, keys)?;
    verify_mandate_chain_for_sod(records, mandate_chain, pr_diff_paths)?;
    Ok(out)
}

/// Outcome of routing tainted or unwitnessed modified paths through the
/// Wave W4 SoD gate (`TASK_STATE_AUTH_REQUIRED` vs `TASK_STATE_COMPLETED`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TaintSodRouteOutcome {
    pub state: &'static str,
    pub quarantined: bool,
    pub protected_hits: Vec<String>,
}

/// Routes modified paths through the SoD high-risk gate under Wave W4 taint
/// rules: any unwitnessed file edit or any `UNTRUSTED_EXTERNAL` /
/// `QUARANTINED_CONFLICT` taint touching a protected path deterministically
/// pauses in `TASK_STATE_AUTH_REQUIRED`.
pub fn route_tainted_paths_for_sod(
    modified_paths: &[String],
    protected_globs: &[String],
    effective_taint_tier: &str,
    unwitnessed_paths: &[String],
) -> TaintSodRouteOutcome {
    let is_tainted_tier = matches!(
        effective_taint_tier,
        "UNTRUSTED_EXTERNAL" | "QUARANTINED_CONFLICT"
    );
    let mut protected_hits = Vec::new();
    for path in modified_paths {
        let hit = protected_globs
            .iter()
            .any(|g| qor_verify_core::mandate::glob_matches_path(g, path));
        if hit && (is_tainted_tier || unwitnessed_paths.iter().any(|u| u == path)) {
            protected_hits.push(path.clone());
        }
    }
    let quarantined = !unwitnessed_paths.is_empty() || !protected_hits.is_empty();
    let state = if quarantined {
        TASK_STATE_AUTH_REQUIRED
    } else {
        TASK_STATE_COMPLETED
    };
    TaintSodRouteOutcome {
        state,
        quarantined,
        protected_hits,
    }
}
