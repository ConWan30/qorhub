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
    pub allow_delete: bool,
    pub max_hop_depth: Option<u32>,
    pub max_usd_cents: u64,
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
    let allow_delete = match caps.get("allow_delete").or_else(|| v.get("allow_delete")) {
        None | Some(Value::Null) => false,
        Some(Value::Bool(b)) => *b,
        _ => return Err(WitnessError::Schema("allow_delete not a boolean")),
    };
    let max_hop_depth = match caps.get("max_hop_depth").or_else(|| v.get("max_hop_depth")) {
        None | Some(Value::Null) => None,
        Some(Value::Int(i)) if *i >= 0 && *i <= u32::MAX as i64 => Some(*i as u32),
        Some(Value::String(s)) if !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()) => Some(
            s.parse::<u32>()
                .map_err(|_| WitnessError::Schema("max_hop_depth out of range"))?,
        ),
        _ => return Err(WitnessError::Schema("max_hop_depth invalid")),
    };
    let max_usd_cents = match caps.get("max_usd_cents").or_else(|| v.get("max_usd_cents")) {
        None | Some(Value::Null) => 0u64,
        Some(Value::Int(i)) if *i >= 0 => *i as u64,
        Some(Value::String(s)) if !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()) => s
            .parse::<u64>()
            .map_err(|_| WitnessError::Schema("max_usd_cents out of range"))?,
        _ => return Err(WitnessError::Schema("max_usd_cents invalid")),
    };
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
        allow_delete,
        max_hop_depth,
        max_usd_cents,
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
    // Delegate shared Wave W3 policy & attenuation invariants (canonical globs,
    // hard-denied governance paths, allow_delete: false, strict max_hop_depth
    // decrement, max_usd_cents non-widening, parent_mandate_sha256 binding,
    // identity continuity, validity window, and fs write/deny scope) to the
    // single-source #![no_std] kernel in qor-verify-core.
    let want = canonical_sha256_hex(parent_doc);
    let pw_refs: Vec<&str> = parent.fs_write_globs.iter().map(String::as_str).collect();
    let pd_refs: Vec<&str> = parent.fs_deny_globs.iter().map(String::as_str).collect();
    let cw_refs: Vec<&str> = child.fs_write_globs.iter().map(String::as_str).collect();
    let cd_refs: Vec<&str> = child.fs_deny_globs.iter().map(String::as_str).collect();
    let (p_hop, c_hop) = match (parent.max_hop_depth, child.max_hop_depth) {
        (None, None) => (1, 0),
        (p, c) => (p.unwrap_or(0), c.unwrap_or(0)),
    };
    let parent_scope = qor_verify_core::mandate::MandateScope {
        mandate_id: &parent.mandate_id,
        issuer_did: &parent.issuer_did,
        audience_agent_did: &parent.audience_agent_did,
        issued_at_unix_s: parent.issued_at_unix_s,
        expires_at_unix_s: parent.expires_at_unix_s,
        parent_mandate_sha256: parent.parent_mandate_sha256.as_deref(),
        fs_write_globs: &pw_refs,
        fs_deny_globs: &pd_refs,
        allow_delete: parent.allow_delete,
        max_hop_depth: p_hop,
        max_usd_cents: parent.max_usd_cents,
    };
    let child_scope = qor_verify_core::mandate::MandateScope {
        mandate_id: &child.mandate_id,
        issuer_did: &child.issuer_did,
        audience_agent_did: &child.audience_agent_did,
        issued_at_unix_s: child.issued_at_unix_s,
        expires_at_unix_s: child.expires_at_unix_s,
        parent_mandate_sha256: child.parent_mandate_sha256.as_deref(),
        fs_write_globs: &cw_refs,
        fs_deny_globs: &cd_refs,
        allow_delete: child.allow_delete,
        max_hop_depth: c_hop,
        max_usd_cents: child.max_usd_cents,
    };
    qor_verify_core::mandate::check_attenuation(&parent_scope, &child_scope, &want)
        .map_err(|e| WitnessError::Attenuation(e.code()))?;
    // Additional qor-witnessd capability sets: cmd, MCP pins, x402, Datalog.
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

// ---------------------------------------------------------------------------
// Mandate -> OS Sandbox write-root compilation (Wave W3, T-0298)
// ---------------------------------------------------------------------------

/// Validate a `Mandate`'s filesystem scope fail-closed using
/// `qor_verify_core::mandate` and resolve its concrete, symlink-free
/// write root directories under `workspace`.
///
/// Rejects before process spawn:
/// - `allow_delete: true`
/// - empty `fs_write_globs`
/// - any non-canonical or ambiguous glob in `fs_write_globs` / `fs_deny_globs`
/// - any write glob overlapping hard-denied paths (`.github/workflows/**`,
///   `.qorhub/**`, `AGENTS.md`)
/// - any symlink component along the resolved path under `workspace`
/// Case-insensitive check: returns `true` if `prefix` is equal to or a parent
/// directory ancestor of `target` (e.g., `".github"` is an ancestor of
/// `".github/workflows"`).
fn path_is_ancestor_or_eq_ci(prefix: &str, target: &str) -> bool {
    if prefix.eq_ignore_ascii_case(target) {
        return true;
    }
    target.len() > prefix.len()
        && target.as_bytes()[..prefix.len()].eq_ignore_ascii_case(prefix.as_bytes())
        && target.as_bytes()[prefix.len()] == b'/'
}

pub fn resolve_mandate_write_roots(
    mandate: &Mandate,
    workspace: &std::path::Path,
) -> Result<Vec<std::path::PathBuf>, WitnessError> {
    use qor_verify_core::mandate::{
        glob_overlaps_hard_denied, glob_static_prefix, globs_intersect_ci, validate_canonical_glob,
    };

    if mandate.allow_delete {
        return Err(WitnessError::Attenuation("allow_delete is forbidden"));
    }
    if mandate.fs_write_globs.is_empty() {
        return Err(WitnessError::Attenuation("fs_write_globs is empty"));
    }
    for dg in &mandate.fs_deny_globs {
        validate_canonical_glob(dg)
            .map_err(|_| WitnessError::Attenuation("non-canonical fs_deny_glob"))?;
    }
    let ws_meta = std::fs::symlink_metadata(workspace)?;
    if ws_meta.file_type().is_symlink() || !ws_meta.is_dir() {
        return Err(WitnessError::SymlinkEscape);
    }

    const HARD_DENIED_ROOTS: [&str; 3] = [".github/workflows", ".qorhub", "AGENTS.md"];

    let mut roots: Vec<std::path::PathBuf> = Vec::new();
    for wg in &mandate.fs_write_globs {
        validate_canonical_glob(wg)
            .map_err(|_| WitnessError::Attenuation("non-canonical fs_write_glob"))?;
        if glob_overlaps_hard_denied(wg) {
            return Err(WitnessError::Attenuation(
                "fs_write_glob overlaps hard-denied path",
            ));
        }
        let prefix = glob_static_prefix(wg).ok_or(WitnessError::Attenuation(
            "fs_write_glob has no static directory prefix",
        ))?;

        // Fail closed if the recursive OS write root `prefix` is equal to or an
        // ancestor of any hard-denied path (e.g., `.github/*.md` -> prefix `.github`
        // would recursively widen write access over `.github/workflows`).
        if HARD_DENIED_ROOTS
            .iter()
            .any(|denied| path_is_ancestor_or_eq_ci(prefix, denied))
        {
            return Err(WitnessError::Attenuation(
                "fs_write_glob prefix is ancestor of hard-denied path",
            ));
        }
        // Fail closed if the recursive OS write root `prefix/**` intersects any
        // `fs_deny_globs` entry.
        let recursive_root_glob = format!("{prefix}/**");
        if mandate
            .fs_deny_globs
            .iter()
            .any(|dg| globs_intersect_ci(&recursive_root_glob, dg) || globs_intersect_ci(prefix, dg))
        {
            return Err(WitnessError::Attenuation(
                "fs_write_glob prefix overlaps fs_deny_glob",
            ));
        }

        // Walk each segment under workspace using symlink_metadata (O_NOFOLLOW semantics)
        // so any symlink escaping workspace or pointing to a hard-denied target fails closed.
        let mut cur = workspace.to_path_buf();
        for seg in prefix.split('/') {
            cur.push(seg);
            let meta = std::fs::symlink_metadata(&cur)?;
            if meta.file_type().is_symlink() {
                return Err(WitnessError::SymlinkEscape);
            }
        }
        if !roots.contains(&cur) {
            roots.push(cur);
        }
    }
    Ok(roots)
}
