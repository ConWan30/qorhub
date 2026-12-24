//! `qor.mandate.v1` engine: structural validation, UCAN-style
//! `parent_mandate_sha256` attenuation (no capability widening), CaMeL
//! five-level taint lattice join with `allowed_readers` intersection, and a
//! deterministic Datalog sink-policy evaluator. All semantics are pinned by
//! `docs/specs/v2/vectors/witness_mandate_taint.v1.json` (44 vectors).

use crate::{is_hex64, WitnessError};
use qor_verify_core::{canonicalize, sha256_32, Value};
use std::collections::BTreeSet;

/// The five-level monotonic taint lattice (0 ≤ … ≤ 4).
pub const TAINT_LEVELS: [&str; 5] = [
    "TRUSTED_OPERATOR",
    "USER_DIRECT",
    "ZKTLS_AUTHENTICATED_WEB",
    "UNTRUSTED_EXTERNAL",
    "QUARANTINED_CONFLICT",
];

/// Allowed `monotonic_source` values in `qor.witness.v1` receipts.
pub const MONOTONIC_SOURCES: [&str; 2] = [
    "tpm2_nv_epoch",
    "software_journal_anchor_required",
];

/// Allowed `outcome` values in `qor.witness.v1` receipts.
pub const RECEIPT_OUTCOMES: [&str; 3] = [
    "EXECUTED",
    "MANDATE_VIOLATION_ABORTED",
    "TAINTED_AUTONOMOUS_ACTION",
];

pub fn taint_level_index(name: &str) -> Option<u8> {
    TAINT_LEVELS.iter().position(|n| *n == name).map(|i| i as u8)
}

/// sha256 of the JCS-v2 canonical bytes of a JSON value — the digest form
/// used for `parent_mandate_sha256` and MCP `tool_def_sha256` pins.
pub fn canonical_sha256_hex(v: &Value) -> String {
    crate::hex_lower(&sha256_32(&canonicalize(v)))
}

// ---------------------------------------------------------------------------
// Mandate structure
// ---------------------------------------------------------------------------

/// A structurally validated `qor.mandate.v1` document.
#[derive(Clone, Debug)]
pub struct Mandate {
    pub mandate_id: String,
    pub issuer_did: String,
    pub audience_agent_did: String,
    pub issued_at_unix_s: u64,
    pub expires_at_unix_s: u64,
    pub nonce_b64u: String,
    pub parent_mandate_sha256: Option<String>,
    pub fs_write_globs: Vec<String>,
    pub fs_deny_globs: Vec<String>,
    pub cmd_allow_argv: Vec<Vec<String>>,
    pub mcp_pinned_tools: Vec<String>,
    pub x402_network: String,
    pub x402_asset: String,
    pub x402_max_per_call: u128,
    pub x402_max_session: u128,
    pub taint_sink_policy_datalog: Vec<String>,
}

fn req_str<'a>(v: &'a Value, key: &str) -> Result<&'a str, WitnessError> {
    v.get(key)
        .and_then(Value::as_str)
        .ok_or(WitnessError::Schema("mandate field missing or not a string"))
}

fn req_str_vec(v: &Value, key: &str) -> Result<Vec<String>, WitnessError> {
    let rows = v
        .get(key)
        .and_then(Value::as_array)
        .ok_or(WitnessError::Schema("mandate field missing or not an array"))?;
    let mut out = Vec::with_capacity(rows.len());
    for r in rows {
        out.push(
            r.as_str()
                .ok_or(WitnessError::Schema("mandate array item not a string"))?
                .to_string(),
        );
    }
    Ok(out)
}

fn req_u64_ascii(v: &Value, key: &str) -> Result<u64, WitnessError> {
    let s = req_str(v, key)?;
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err(WitnessError::Schema("unix-time field not base-10 ASCII"));
    }
    s.parse::<u64>()
        .map_err(|_| WitnessError::Schema("unix-time field out of range"))
}

fn req_u128_ascii(v: &Value, key: &str) -> Result<u128, WitnessError> {
    let s = req_str(v, key)?;
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err(WitnessError::Schema("atomic-amount field not base-10 ASCII"));
    }
    s.parse::<u128>()
        .map_err(|_| WitnessError::Schema("atomic-amount field out of range"))
}

/// Parse and structurally validate a `qor.mandate.v1` document.
pub fn validate_mandate(v: &Value) -> Result<Mandate, WitnessError> {
    if v.get("schema").and_then(Value::as_str) != Some("qor.mandate.v1") {
        return Err(WitnessError::Schema("schema != qor.mandate.v1"));
    }
    let caps = v
        .get("capabilities")
        .ok_or(WitnessError::Schema("capabilities missing"))?;
    let fs_write_globs = req_str_vec(caps, "fs_write_globs")?;
    let fs_deny_globs = req_str_vec(caps, "fs_deny_globs")?;
    let argv_rows = caps
        .get("cmd_allow_argv")
        .and_then(Value::as_array)
        .ok_or(WitnessError::Schema("cmd_allow_argv missing or not an array"))?;
    let mut cmd_allow_argv = Vec::with_capacity(argv_rows.len());
    for row in argv_rows {
        let args = row
            .as_array()
            .ok_or(WitnessError::Schema("cmd_allow_argv row not an array"))?;
        let mut argv = Vec::with_capacity(args.len());
        for a in args {
            argv.push(
                a.as_str()
                    .ok_or(WitnessError::Schema("cmd_allow_argv arg not a string"))?
                    .to_string(),
            );
        }
        if argv.is_empty() {
            return Err(WitnessError::Schema("cmd_allow_argv row empty"));
        }
        cmd_allow_argv.push(argv);
    }
    let tool_rows = caps
        .get("mcp_pinned_tools")
        .and_then(Value::as_array)
        .ok_or(WitnessError::Schema("mcp_pinned_tools missing or not an array"))?;
    let mut mcp_pinned_tools = Vec::with_capacity(tool_rows.len());
    for row in tool_rows {
        let uri = req_str(row, "server_resource_uri")?;
        let name = req_str(row, "tool_name")?;
        let sha = req_str(row, "tool_def_sha256")?;
        if !is_hex64(sha) {
            return Err(WitnessError::Schema("tool_def_sha256 not lowercase hex64"));
        }
        mcp_pinned_tools.push(format!("{uri}|{name}|{sha}"));
    }
    let x = caps
        .get("x402_spend_limit")
        .ok_or(WitnessError::Schema("x402_spend_limit missing"))?;
    let x402_network = req_str(x, "network")?.to_string();
    let x402_asset = req_str(x, "asset")?.to_string();
    let x402_max_per_call = req_u128_ascii(x, "max_per_call_atomic")?;
    let x402_max_session = req_u128_ascii(x, "max_session_atomic")?;
    let rules = req_str_vec(v, "taint_sink_policy_datalog")?;
    for r in &rules {
        parse_rule(r)?; // reject unparseable policy lines up front
    }
    let nonce = req_str(v, "nonce_b64u")?;
    if nonce.is_empty() || !nonce.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_') {
        return Err(WitnessError::Schema("nonce_b64u missing or not base64url"));
    }
    let parent_sha = match v.get("parent_mandate_sha256") {
        Some(Value::Null) | None => None,
        Some(Value::String(s)) => {
            if !is_hex64(s) {
                return Err(WitnessError::Schema("parent_mandate_sha256 not hex64"));
            }
            Some(s.clone())
        }
        _ => return Err(WitnessError::Schema("parent_mandate_sha256 wrong type")),
    };
    let issued = req_u64_ascii(v, "issued_at_unix_s")?;
    let expires = req_u64_ascii(v, "expires_at_unix_s")?;
    if expires <= issued {
        return Err(WitnessError::Schema("expires_at_unix_s <= issued_at_unix_s"));
    }
    Ok(Mandate {
        mandate_id: req_str(v, "mandate_id")?.to_string(),
        issuer_did: req_str(v, "issuer_did")?.to_string(),
        audience_agent_did: req_str(v, "audience_agent_did")?.to_string(),
        issued_at_unix_s: issued,
        expires_at_unix_s: expires,
        nonce_b64u: nonce.to_string(),
        parent_mandate_sha256: parent_sha,
        fs_write_globs,
        fs_deny_globs,
        cmd_allow_argv,
        mcp_pinned_tools,
        x402_network,
        x402_asset,
        x402_max_per_call,
        x402_max_session,
        taint_sink_policy_datalog: rules,
    })
}

/// Validity window: `issued_at_unix_s <= now < expires_at_unix_s`.
pub fn mandate_valid_at(m: &Mandate, now_unix_s: u64) -> bool {
    m.issued_at_unix_s <= now_unix_s && now_unix_s < m.expires_at_unix_s
}

// ---------------------------------------------------------------------------
// UCAN attenuation: child capabilities must never widen parent capabilities.
// ---------------------------------------------------------------------------

/// Verify `child` is a strict attenuation of `parent` and that its
/// `parent_mandate_sha256` equals the canonical sha256 of the parent doc.
pub fn check_attenuation(
    parent_doc: &Value,
    parent: &Mandate,
    child: &Mandate,
) -> Result<(), WitnessError> {
    // 1. Chain binding: child pins the parent's canonical hash.
    let want = canonical_sha256_hex(parent_doc);
    match &child.parent_mandate_sha256 {
        Some(h) if *h == want => {}
        _ => return Err(WitnessError::Attenuation("parent_mandate_sha256 mismatch")),
    }
    // 2. Identity continuity: same issuer and same delegatee.
    if child.issuer_did != parent.issuer_did {
        return Err(WitnessError::Attenuation("issuer_did changed"));
    }
    if child.audience_agent_did != parent.audience_agent_did {
        return Err(WitnessError::Attenuation("audience_agent_did changed"));
    }
    // 3. Validity window can only shrink: child ⊆ parent window.
    if child.issued_at_unix_s < parent.issued_at_unix_s
        || child.expires_at_unix_s > parent.expires_at_unix_s
    {
        return Err(WitnessError::Attenuation("validity window widened"));
    }
    // 4. Capability sets: allow-lists may only shrink, deny-lists may only
    //    grow, numeric ceilings may only decrease.
    let pw: BTreeSet<&String> = parent.fs_write_globs.iter().collect();
    let cw: BTreeSet<&String> = child.fs_write_globs.iter().collect();
    if !cw.is_subset(&pw) {
        return Err(WitnessError::Attenuation("fs_write_globs widened"));
    }
    let pd: BTreeSet<&String> = parent.fs_deny_globs.iter().collect();
    let cd: BTreeSet<&String> = child.fs_deny_globs.iter().collect();
    if !pd.is_subset(&cd) {
        return Err(WitnessError::Attenuation("fs_deny_globs shrank"));
    }
    let pc: BTreeSet<Vec<String>> = parent.cmd_allow_argv.iter().cloned().collect();
    let cc: BTreeSet<Vec<String>> = child.cmd_allow_argv.iter().cloned().collect();
    if !cc.is_subset(&pc) {
        return Err(WitnessError::Attenuation("cmd_allow_argv widened"));
    }
    let pt: BTreeSet<&String> = parent.mcp_pinned_tools.iter().collect();
    let ct: BTreeSet<&String> = child.mcp_pinned_tools.iter().collect();
    if !ct.is_subset(&pt) {
        return Err(WitnessError::Attenuation("mcp_pinned_tools changed"));
    }
    if child.x402_network != parent.x402_network || child.x402_asset != parent.x402_asset {
        return Err(WitnessError::Attenuation("x402 rail changed"));
    }
    if child.x402_max_per_call > parent.x402_max_per_call
        || child.x402_max_session > parent.x402_max_session
    {
        return Err(WitnessError::Attenuation("x402 budget widened"));
    }
    let pr: BTreeSet<&String> = parent.taint_sink_policy_datalog.iter().collect();
    let cr: BTreeSet<&String> = child.taint_sink_policy_datalog.iter().collect();
    if !cr.is_subset(&pr) {
        return Err(WitnessError::Attenuation("taint_sink_policy_datalog widened"));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// CaMeL taint lattice join.
// ---------------------------------------------------------------------------

/// A validated `qor.taint.v1` record.
#[derive(Clone, Debug)]
pub struct TaintRecord {
    pub level: u8,
    pub level_name: String,
    pub allowed_readers: BTreeSet<String>,
}

/// Join taint records: the lattice max level wins and `allowed_readers`
/// intersect. Errors: bad level name, level out of range, name/level
/// mismatch, empty input — all fail closed.
pub fn join_taint(records: &[Value]) -> Result<TaintRecord, WitnessError> {
    if records.is_empty() {
        return Err(WitnessError::Schema("empty taint record set"));
    }
    let mut max_level = 0u8;
    let mut readers: Option<BTreeSet<String>> = None;
    for r in records {
        if r.get("schema").and_then(Value::as_str) != Some("qor.taint.v1") {
            return Err(WitnessError::Schema("schema != qor.taint.v1"));
        }
        let level = r
            .get("level")
            .and_then(Value::as_int)
            .ok_or(WitnessError::Schema("level missing"))?;
        if !(0..=4).contains(&level) {
            return Err(WitnessError::Schema("taint level out of range"));
        }
        let name = r
            .get("level_name")
            .and_then(Value::as_str)
            .ok_or(WitnessError::Schema("level_name missing"))?;
        let named = taint_level_index(name)
            .ok_or(WitnessError::Schema("unknown taint level name"))?;
        if named != level as u8 {
            return Err(WitnessError::Schema("level/level_name mismatch"));
        }
        max_level = max_level.max(level as u8);
        let set: BTreeSet<String> = req_str_vec(r, "allowed_readers")?.into_iter().collect();
        readers = Some(match readers {
            None => set,
            Some(acc) => acc.intersection(&set).cloned().collect(),
        });
    }
    Ok(TaintRecord {
        level: max_level,
        level_name: TAINT_LEVELS[max_level as usize].to_string(),
        allowed_readers: readers.unwrap_or_default(),
    })
}

// ---------------------------------------------------------------------------
// Deterministic Datalog sink policy evaluator.
// ---------------------------------------------------------------------------

/// Facts bound at evaluation time for one requested side effect.
#[derive(Clone, Debug)]
pub struct SinkFacts<'a> {
    pub mandate_valid: bool,
    pub within_budget: bool,
    pub allowed_readers: &'a [String],
    pub target_host: &'a str,
    pub sink: &'a str,
    /// Taint level *name* of the triggering argument/flow.
    pub taint_level_name: &'a str,
}

#[derive(Clone, Debug, PartialEq)]
enum Term {
    /// `name("lit", $var, true)` — predicate call; args are
    /// `Arg::Lit`/`Arg::Var`/`Arg::Bool`.
    Call(String, Vec<Arg>),
    /// `$var >= "LEVEL_NAME"`.
    Ge(String, String),
    /// `!$var.contains($var2)` — membership negation.
    NotContains(String, String),
}

#[derive(Clone, Debug, PartialEq)]
enum Arg {
    Lit(String),
    Var(String),
    Bool(bool),
}

#[derive(Clone, Debug, PartialEq)]
enum Effect {
    Deny,
    Allow,
}

#[derive(Clone, Debug)]
struct Rule {
    effect: Effect,
    terms: Vec<Term>,
}

fn parse_arg(s: &str) -> Result<Arg, WitnessError> {
    let s = s.trim();
    if let Some(rest) = s.strip_prefix('$') {
        if rest.is_empty() {
            return Err(WitnessError::PolicyParse);
        }
        return Ok(Arg::Var(rest.to_string()));
    }
    if s == "true" {
        return Ok(Arg::Bool(true));
    }
    if s == "false" {
        return Ok(Arg::Bool(false));
    }
    if s.len() >= 2 && s.starts_with('"') && s.ends_with('"') {
        return Ok(Arg::Lit(s[1..s.len() - 1].to_string()));
    }
    Err(WitnessError::PolicyParse)
}

fn parse_term(s: &str) -> Result<Term, WitnessError> {
    let s = s.trim();
    // Negated membership: !$r.contains($h)
    if let Some(rest) = s.strip_prefix('!') {
        let rest = rest.trim().trim_end_matches(';').trim();
        let (list, tail) = rest
            .strip_prefix('$')
            .and_then(|r| r.split_once(".contains("))
            .ok_or(WitnessError::PolicyParse)?;
        let item = tail
            .strip_suffix(')')
            .and_then(|t| t.trim().strip_prefix('$'))
            .ok_or(WitnessError::PolicyParse)?;
        if list.is_empty() || item.is_empty() {
            return Err(WitnessError::PolicyParse);
        }
        return Ok(Term::NotContains(list.to_string(), item.to_string()));
    }
    // Level comparison: $t >= "LEVEL"
    if let Some(rest) = s.strip_prefix('$') {
        if let Some((var, lvl)) = rest.split_once(">=") {
            let lvl = lvl.trim().trim_end_matches(';').trim();
            let lvl = lvl
                .strip_prefix('"')
                .and_then(|l| l.strip_suffix('"'))
                .ok_or(WitnessError::PolicyParse)?;
            if var.trim().is_empty() {
                return Err(WitnessError::PolicyParse);
            }
            return Ok(Term::Ge(var.trim().to_string(), lvl.to_string()));
        }
    }
    // Predicate call: name(arg, ...)
    let (name, inside) = s
        .split_once('(')
        .ok_or(WitnessError::PolicyParse)?;
    let inside = inside
        .trim()
        .trim_end_matches(';')
        .trim()
        .strip_suffix(')')
        .ok_or(WitnessError::PolicyParse)?;
    if name.trim().is_empty() {
        return Err(WitnessError::PolicyParse);
    }
    let mut args = Vec::new();
    for a in inside.split(',') {
        args.push(parse_arg(a)?);
    }
    Ok(Term::Call(name.trim().to_string(), args))
}

/// Split a rule's term list on top-level commas (never inside parens or
/// quotes) — `arg_taint($t), $t >= "LEVEL"` are two distinct terms.
fn split_terms(s: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut depth = 0i32;
    let mut in_str = false;
    let mut cur = String::new();
    for c in s.chars() {
        match c {
            '"' => { in_str = !in_str; cur.push(c); }
            '(' if !in_str => { depth += 1; cur.push(c); }
            ')' if !in_str => { depth -= 1; cur.push(c); }
            ',' if !in_str && depth == 0 => { out.push(cur.trim().to_string()); cur.clear(); }
            _ => cur.push(c),
        }
    }
    let last = cur.trim().to_string();
    if !last.is_empty() {
        out.push(last);
    }
    out
}

fn parse_rule(s: &str) -> Result<Rule, WitnessError> {
    let s = s.trim();
    let (effect, rest) = if let Some(r) = s.strip_prefix("deny if ") {
        (Effect::Deny, r)
    } else if let Some(r) = s.strip_prefix("allow if ") {
        (Effect::Allow, r)
    } else {
        return Err(WitnessError::PolicyParse);
    };
    let rest = rest.trim();
    let mut terms = Vec::new();
    for t in split_terms(rest) {
        terms.push(parse_term(&t)?);
    }
    if terms.is_empty() {
        return Err(WitnessError::PolicyParse);
    }
    Ok(Rule { effect, terms })
}

#[derive(Clone, Debug)]
enum Bound<'a> {
    Str(&'a str),
    List(&'a [String]),
}

fn eval_term<'a>(
    term: &Term,
    facts: &SinkFacts<'a>,
    binds: &mut Vec<(String, Bound<'a>)>,
) -> bool {
    fn get<'b, 'a>(name: &str, binds: &'b [(String, Bound<'a>)]) -> Option<&'b Bound<'a>> {
        binds.iter().find(|(n, _)| n == name).map(|(_, b)| b)
    }
    match term {
        Term::Call(name, args) => {
            match (name.as_str(), args.as_slice()) {
                ("sink", [Arg::Lit(l)]) => facts.sink == l,
                // arg_taint / trigger_taint bind the flow's taint level.
                ("arg_taint", [Arg::Var(v)]) | ("trigger_taint", [Arg::Var(v)]) => {
                    if facts.taint_level_name.is_empty() {
                        return false;
                    }
                    binds.push((v.clone(), Bound::Str(facts.taint_level_name)));
                    true
                }
                ("payload_reader_acl", [Arg::Var(v)]) => {
                    binds.push((v.clone(), Bound::List(facts.allowed_readers)));
                    true
                }
                ("target_host", [Arg::Var(v)]) => {
                    binds.push((v.clone(), Bound::Str(facts.target_host)));
                    true
                }
                ("mandate_valid", [Arg::Bool(w)]) => facts.mandate_valid == *w,
                ("within_budget", [Arg::Bool(w)]) => facts.within_budget == *w,
                _ => false, // unknown predicate fails closed
            }
        }
        Term::Ge(var, level) => {
            let lhs = match get(var, binds) {
                Some(Bound::Str(s)) => *s,
                _ => return false,
            };
            let (Some(l), Some(r)) = (taint_level_index(lhs), taint_level_index(level)) else {
                return false;
            };
            l >= r
        }
        Term::NotContains(list, item) => {
            let (Some(Bound::List(rs)), Some(Bound::Str(h))) = (get(list, binds), get(item, binds)) else {
                return false;
            };
            !rs.iter().any(|r| r == h)
        }
    }
}

fn rule_matches(rule: &Rule, facts: &SinkFacts<'_>) -> bool {
    let mut binds = Vec::new();
    rule.terms.iter().all(|t| eval_term(t, facts, &mut binds))
}

/// Evaluate the sink policy: any matching `deny` rule decides DENY; else a
/// matching `allow` rule decides ALLOW; else fail closed to DENY.
pub fn eval_sink(rules: &[String], facts: &SinkFacts<'_>) -> Result<bool, WitnessError> {
    let mut parsed = Vec::with_capacity(rules.len());
    for r in rules {
        parsed.push(parse_rule(r)?);
    }
    if parsed.iter().any(|r| r.effect == Effect::Deny && rule_matches(r, facts)) {
        return Ok(false); // DENY
    }
    if parsed.iter().any(|r| r.effect == Effect::Allow && rule_matches(r, facts)) {
        return Ok(true); // ALLOW
    }
    Ok(false) // fail closed
}

// ---------------------------------------------------------------------------
// MCP tool pin (rug-pull) check.
// ---------------------------------------------------------------------------

/// Verify a `tools/list` entry matches its pinned canonical sha256.
pub fn check_tool_pin(pinned_tool_def_sha256: &str, entry: &Value) -> bool {
    canonical_sha256_hex(entry) == pinned_tool_def_sha256
}

// ---------------------------------------------------------------------------
// `qor.witness.v1` receipt structure validation.
// ---------------------------------------------------------------------------

/// Validate a `qor.witness.v1` receipt object. Errors are fail-closed and
/// deliberately uniform: any structural inconsistency rejects the record.
pub fn validate_receipt(v: &Value) -> Result<(), WitnessError> {
    if v.get("schema").and_then(Value::as_str) != Some("qor.witness.v1") {
        return Err(WitnessError::BadReceipt("schema"));
    }
    for k in ["tree:pre", "tree:post", "tree:products", "stdout_sha256", "stderr_sha256", "mandate_sha256"] {
        match v.get(k).and_then(Value::as_str) {
            Some(s) if is_hex64(s) => {}
            _ => return Err(WitnessError::BadReceipt("hex64 field")),
        }
    }
    let argv = v
        .get("argv")
        .and_then(Value::as_array)
        .ok_or(WitnessError::BadReceipt("argv"))?;
    if argv.iter().any(|a| a.as_str().is_none()) {
        return Err(WitnessError::BadReceipt("argv"));
    }
    match v.get("host_epoch").and_then(Value::as_str) {
        Some(s) if !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()) => {}
        _ => return Err(WitnessError::BadReceipt("host_epoch")),
    }
    match v.get("epoch_hop_seq").and_then(Value::as_int) {
        Some(n) if n >= 0 => {}
        _ => return Err(WitnessError::BadReceipt("epoch_hop_seq")),
    }
    match v.get("monotonic_source").and_then(Value::as_str) {
        Some(s) if MONOTONIC_SOURCES.contains(&s) => {}
        _ => return Err(WitnessError::BadReceipt("monotonic_source")),
    }
    match v.get("sandbox_profile").and_then(Value::as_str) {
        Some(s) if !s.is_empty() => {}
        _ => return Err(WitnessError::BadReceipt("sandbox_profile")),
    }
    let outcome = v
        .get("outcome")
        .and_then(Value::as_str)
        .ok_or(WitnessError::BadReceipt("outcome"))?;
    if !RECEIPT_OUTCOMES.contains(&outcome) {
        return Err(WitnessError::BadReceipt("outcome"));
    }
    // ABORTED receipts carry null exit_code; terminal outcomes carry an int.
    let exit = v.get("exit_code");
    match (outcome, exit) {
        ("MANDATE_VIOLATION_ABORTED", Some(Value::Null)) => {}
        ("EXECUTED" | "TAINTED_AUTONOMOUS_ACTION", Some(Value::Int(_))) => {}
        _ => return Err(WitnessError::BadReceipt("outcome/exit_code")),
    }
    Ok(())
}
