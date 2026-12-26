//! `qor.mandate.v1` fail-closed mandate policy, canonical glob validation,
//! hard-denied governance path enforcement, UCAN-style monotonic attenuation
//! (`check_attenuation`), and full `parent_mandate_sha256` chain replay.
//!
//! Strictly `#![no_std]`: all core glob validation, exact glob-intersection
//! hard-deny checks, path matching, and `check_attenuation` run without
//! `alloc`. Owned JSON-backed chain replay is gated behind
//! `#[cfg(feature = "alloc")]`.

#[cfg(feature = "alloc")]
extern crate alloc;

#[cfg(feature = "alloc")]
use alloc::{string::String, vec::Vec};

/// Maximum number of mandates allowed in one replayed delegation chain.
pub const MAX_MANDATE_CHAIN_DEPTH: usize = 64;

/// Maximum number of `/`-separated segments in a canonical glob or path.
pub const MAX_PATH_SEGMENTS: usize = 64;

/// Maximum byte length of one segment for exact wildcard intersection DP.
/// Segments exceeding this bound fail closed as potentially overlapping.
const MAX_INTERSECT_SEG_BYTES: usize = 128;

/// Normative hard-denied governance/control paths that no mandate may ever
/// grant write access to.
pub const HARD_DENIED_GLOBS: [&str; 3] = [
    ".github/workflows/**",
    ".qorhub/**",
    "AGENTS.md",
];

/// Hard-denied targets checked via exact glob intersection (including directory
/// roots so `.github/*` cannot match `.github/workflows`).
const HARD_DENIED_INTERSECT_TARGETS: [&str; 5] = [
    ".github/workflows/**",
    ".github/workflows",
    ".qorhub/**",
    ".qorhub",
    "AGENTS.md",
];

/// Fail-closed mandate validation, attenuation, and chain-replay errors.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MandateError {
    /// Glob is empty, non-canonical, contains traversal (`..`, `.`),
    /// backslashes, `:`, leading/trailing `/`, control/bidi chars, or
    /// ambiguous wildcard syntax (`***`, `?`, `[`, `{`, mixed `**` in segment).
    NonCanonicalGlob,
    /// Relative diff/target path is empty, absolute, contains traversal,
    /// backslashes, `:`, control/bidi chars, or glob metacharacters.
    NonCanonicalPath,
    /// Write glob or diff path targets or overlaps a hard-denied path
    /// (`.github/workflows/**`, `.qorhub/**`, `AGENTS.md`).
    HardDeniedPath,
    /// Mandate sets `allow_delete: true`; deletion is forbidden by default.
    DeleteNotAllowed,
    /// Parent mandate has `max_hop_depth == 0` and cannot be attenuated further.
    HopDepthExhausted,
    /// Child mandate did not strictly decrement `max_hop_depth`.
    HopDepthNotDecremented,
    /// Child mandate widened `max_usd_cents` beyond parent's ceiling.
    SpendLimitWidened,
    /// Root mandate set `max_usd_cents > 0` under default zero-spend policy.
    DefaultSpendNonZero,
    /// Child `fs_write_globs` widened beyond parent `fs_write_globs`.
    WriteScopeWidened,
    /// Child `fs_deny_globs` shrank relative to parent `fs_deny_globs`.
    DenyScopeShrank,
    /// Validity window is inverted (`expires <= issued`) or widened.
    ValidityWindowWidened,
    /// `issuer_did` or `audience_agent_did` changed across attenuation.
    IdentityMismatch,
    /// Child `parent_mandate_sha256` does not match parent canonical SHA-256.
    ParentHashMismatch,
    /// Mandate chain is empty or root unexpectedly declares a parent hash.
    EmptyChain,
    /// Mandate chain exceeds `MAX_MANDATE_CHAIN_DEPTH`.
    ChainDepthExceeded,
    /// A PR diff path is not permitted by the replayed attenuated mandate.
    PathOutsideMandate,
    /// Duplicate `mandate_id` detected in a delegation chain (cycle/replay).
    DuplicateMandateId,
    /// JSON mandate document is missing required fields or has invalid types.
    SchemaInvalid,
}

impl MandateError {
    pub const fn code(&self) -> &'static str {
        match self {
            Self::NonCanonicalGlob => "MANDATE_NON_CANONICAL_GLOB",
            Self::NonCanonicalPath => "MANDATE_NON_CANONICAL_PATH",
            Self::HardDeniedPath => "MANDATE_HARD_DENIED_PATH",
            Self::DeleteNotAllowed => "MANDATE_DELETE_NOT_ALLOWED",
            Self::HopDepthExhausted => "MANDATE_HOP_DEPTH_EXHAUSTED",
            Self::HopDepthNotDecremented => "MANDATE_HOP_DEPTH_NOT_DECREMENTED",
            Self::SpendLimitWidened => "MANDATE_SPEND_LIMIT_WIDENED",
            Self::DefaultSpendNonZero => "MANDATE_DEFAULT_SPEND_NON_ZERO",
            Self::WriteScopeWidened => "MANDATE_WRITE_SCOPE_WIDENED",
            Self::DenyScopeShrank => "MANDATE_DENY_SCOPE_SHRANK",
            Self::ValidityWindowWidened => "MANDATE_VALIDITY_WINDOW_WIDENED",
            Self::IdentityMismatch => "MANDATE_IDENTITY_MISMATCH",
            Self::ParentHashMismatch => "MANDATE_PARENT_HASH_MISMATCH",
            Self::EmptyChain => "MANDATE_EMPTY_CHAIN",
            Self::ChainDepthExceeded => "MANDATE_CHAIN_DEPTH_EXCEEDED",
            Self::PathOutsideMandate => "MANDATE_PATH_OUTSIDE_SCOPE",
            Self::DuplicateMandateId => "MANDATE_DUPLICATE_ID",
            Self::SchemaInvalid => "MANDATE_SCHEMA_INVALID",
        }
    }
}

/// Zero-alloc borrowed mandate scope view for `#![no_std]` policy and
/// attenuation checks.
#[derive(Clone, Copy, Debug)]
pub struct MandateScope<'a> {
    pub mandate_id: &'a str,
    pub issuer_did: &'a str,
    pub audience_agent_did: &'a str,
    pub issued_at_unix_s: u64,
    pub expires_at_unix_s: u64,
    pub parent_mandate_sha256: Option<&'a str>,
    pub fs_write_globs: &'a [&'a str],
    pub fs_deny_globs: &'a [&'a str],
    pub allow_delete: bool,
    pub max_hop_depth: u32,
    pub max_usd_cents: u64,
}

fn is_hex64(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn is_bidi_char(c: char) -> bool {
    matches!(
        c,
        '\u{061C}'
            | '\u{200E}'..='\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2066}'..='\u{2069}'
    )
}

/// Reject control characters (ASCII and Unicode), Unicode bidi overrides/isolates,
/// backslashes, and `:` (Windows drive-relative paths like `C:foo`).
fn has_bad_chars(s: &str) -> bool {
    s.chars()
        .any(|c| c.is_control() || is_bidi_char(c) || c == '\\' || c == ':')
}

/// Validate a canonical relative POSIX path (no globs, no traversal).
pub fn validate_canonical_rel_path(path: &str) -> Result<(), MandateError> {
    if path.is_empty()
        || has_bad_chars(path)
        || path.starts_with('/')
        || path.ends_with('/')
        || path.starts_with(' ')
        || path.ends_with(' ')
    {
        return Err(MandateError::NonCanonicalPath);
    }
    let mut seg_count = 0usize;
    for seg in path.split('/') {
        seg_count += 1;
        if seg_count > MAX_PATH_SEGMENTS || seg.is_empty() || seg == "." || seg == ".." {
            return Err(MandateError::NonCanonicalPath);
        }
        if seg
            .bytes()
            .any(|b| matches!(b, b'*' | b'?' | b'[' | b']' | b'{' | b'}'))
        {
            return Err(MandateError::NonCanonicalPath);
        }
    }
    Ok(())
}

/// Validate a canonical mandate glob expression.
///
/// Rejects fail-closed:
/// - empty globs, leading/trailing whitespace, control/bidi chars, backslashes, `:`
/// - leading `/`, trailing `/`, empty segments (`//`), `.` or `..`
/// - ambiguous metacharacters (`?`, `[`, `]`, `{`, `}`)
/// - `***` or `**` mixed with non-separator chars inside a segment
/// - consecutive `**/**` segments
/// - more than `MAX_PATH_SEGMENTS` segments
pub fn validate_canonical_glob(glob: &str) -> Result<(), MandateError> {
    if glob.is_empty()
        || has_bad_chars(glob)
        || glob.starts_with('/')
        || glob.ends_with('/')
        || glob.starts_with(' ')
        || glob.ends_with(' ')
    {
        return Err(MandateError::NonCanonicalGlob);
    }
    let mut seg_count = 0usize;
    let mut prev_doublestar = false;
    for seg in glob.split('/') {
        seg_count += 1;
        if seg_count > MAX_PATH_SEGMENTS || seg.is_empty() || seg == "." || seg == ".." {
            return Err(MandateError::NonCanonicalGlob);
        }
        if seg
            .bytes()
            .any(|b| matches!(b, b'?' | b'[' | b']' | b'{' | b'}'))
        {
            return Err(MandateError::NonCanonicalGlob);
        }
        if seg == "**" {
            if prev_doublestar {
                return Err(MandateError::NonCanonicalGlob);
            }
            prev_doublestar = true;
            continue;
        }
        prev_doublestar = false;
        // Any "**" inside a non-"**" segment (including "***", "a**", "**b") is ambiguous.
        if seg.contains("**") {
            return Err(MandateError::NonCanonicalGlob);
        }
    }
    Ok(())
}

/// Case-insensitive ASCII prefix/exact check for hard-denied governance paths.
pub fn is_hard_denied_path(path: &str) -> bool {
    let wf_prefix = ".github/workflows/";
    let qor_prefix = ".qorhub/";
    path.eq_ignore_ascii_case("AGENTS.md")
        || path.eq_ignore_ascii_case(".github/workflows")
        || (path.len() > wf_prefix.len()
            && path.as_bytes()[..wf_prefix.len()].eq_ignore_ascii_case(wf_prefix.as_bytes()))
        || path.eq_ignore_ascii_case(".qorhub")
        || (path.len() > qor_prefix.len()
            && path.as_bytes()[..qor_prefix.len()].eq_ignore_ascii_case(qor_prefix.as_bytes()))
}

/// Match a single segment pattern containing zero or more `*` wildcards
/// against a concrete segment (iterative, O(n*m), zero recursion).
fn seg_matches(pat: &str, seg: &str, case_insensitive: bool) -> bool {
    let p = pat.as_bytes();
    let s = seg.as_bytes();
    let (mut pi, mut si) = (0usize, 0usize);
    let (mut star_p, mut star_s) = (None, 0usize);
    while si < s.len() {
        if pi < p.len() && p[pi] == b'*' {
            star_p = Some(pi);
            pi += 1;
            star_s = si;
        } else if pi < p.len()
            && (p[pi] == s[si] || (case_insensitive && p[pi].eq_ignore_ascii_case(&s[si])))
        {
            pi += 1;
            si += 1;
        } else if let Some(sp) = star_p {
            pi = sp + 1;
            star_s += 1;
            si = star_s;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == b'*' {
        pi += 1;
    }
    pi == p.len()
}

/// Exact case-insensitive single-segment wildcard intersection DP: returns
/// `true` iff there exists at least one concrete segment matched by both `a`
/// and `b` (where `*` matches zero or more bytes). Fails closed (`true`) if
/// either segment exceeds `MAX_INTERSECT_SEG_BYTES`.
fn seg_intersects_ci(a: &str, b: &str) -> bool {
    let ab = a.as_bytes();
    let bb = b.as_bytes();
    if ab.len() > MAX_INTERSECT_SEG_BYTES || bb.len() > MAX_INTERSECT_SEG_BYTES {
        return true;
    }
    let bn = bb.len();
    let mut prev = [false; MAX_INTERSECT_SEG_BYTES + 1];
    let mut curr = [false; MAX_INTERSECT_SEG_BYTES + 1];
    prev[0] = true;
    for (j, &bc) in bb.iter().enumerate() {
        if bc == b'*' {
            prev[j + 1] = prev[j];
        }
    }
    for &ac in ab {
        curr.fill(false);
        if ac == b'*' {
            curr[0] = prev[0];
        }
        for (j, &bc) in bb.iter().enumerate() {
            let mut ok = false;
            if ac == b'*' {
                ok |= prev[j + 1] || curr[j];
            }
            if bc == b'*' {
                ok |= curr[j] || prev[j + 1];
            }
            if ac != b'*' && bc != b'*' && ac.eq_ignore_ascii_case(&bc) {
                ok |= prev[j];
            }
            curr[j + 1] = ok;
        }
        prev = curr;
    }
    prev[bn]
}

/// Exact `#![no_std]` case-insensitive glob intersection DP: returns `true`
/// iff there exists at least one concrete path matched by both `a` and `b`.
/// Fails closed (`true`) if either glob exceeds `MAX_PATH_SEGMENTS`.
pub fn globs_intersect_ci(a: &str, b: &str) -> bool {
    let mut a_segs: [&str; MAX_PATH_SEGMENTS] = [""; MAX_PATH_SEGMENTS];
    let mut b_segs: [&str; MAX_PATH_SEGMENTS] = [""; MAX_PATH_SEGMENTS];
    let mut an = 0usize;
    for seg in a.split('/') {
        if an >= MAX_PATH_SEGMENTS {
            return true;
        }
        a_segs[an] = seg;
        an += 1;
    }
    let mut bn = 0usize;
    for seg in b.split('/') {
        if bn >= MAX_PATH_SEGMENTS {
            return true;
        }
        b_segs[bn] = seg;
        bn += 1;
    }

    let mut prev = [false; MAX_PATH_SEGMENTS + 1];
    let mut curr = [false; MAX_PATH_SEGMENTS + 1];
    prev[0] = true;
    for (j, &bs) in b_segs[..bn].iter().enumerate() {
        if bs == "**" {
            prev[j + 1] = prev[j];
        }
    }
    for &as_seg in &a_segs[..an] {
        curr.fill(false);
        if as_seg == "**" {
            curr[0] = prev[0];
        }
        for (j, &bs_seg) in b_segs[..bn].iter().enumerate() {
            let mut ok = false;
            if as_seg == "**" {
                ok |= prev[j + 1] || curr[j];
            }
            if bs_seg == "**" {
                ok |= curr[j] || prev[j + 1];
            }
            if as_seg != "**" && bs_seg != "**" && seg_intersects_ci(as_seg, bs_seg) {
                ok |= prev[j];
            }
            curr[j + 1] = ok;
        }
        prev = curr;
    }
    prev[bn]
}

/// Deterministic, bounded, `#![no_std]` glob matcher over `/`-separated segments.
/// Assumes both `glob` and `path` have <= `MAX_PATH_SEGMENTS` segments.
pub fn glob_matches_path(glob: &str, path: &str) -> bool {
    glob_matches_path_inner(glob, path, false)
}

fn glob_matches_path_inner(glob: &str, path: &str, case_insensitive: bool) -> bool {
    let mut g_segs: [&str; MAX_PATH_SEGMENTS] = [""; MAX_PATH_SEGMENTS];
    let mut p_segs: [&str; MAX_PATH_SEGMENTS] = [""; MAX_PATH_SEGMENTS];
    let mut gn = 0usize;
    for seg in glob.split('/') {
        if gn >= MAX_PATH_SEGMENTS {
            return false;
        }
        g_segs[gn] = seg;
        gn += 1;
    }
    let mut pn = 0usize;
    for seg in path.split('/') {
        if pn >= MAX_PATH_SEGMENTS {
            return false;
        }
        p_segs[pn] = seg;
        pn += 1;
    }

    // Iterative DP over (gi, pi): dp[pi] = whether g_segs[..gi] matches p_segs[..pi].
    let mut dp = [false; MAX_PATH_SEGMENTS + 1];
    let mut next = [false; MAX_PATH_SEGMENTS + 1];
    dp[0] = true;

    for &g_seg in &g_segs[..gn] {
        next.fill(false);
        if g_seg == "**" {
            // "**" matches 0 or more path segments.
            let mut seen = false;
            for (d, n) in dp[..=pn].iter().zip(next[..=pn].iter_mut()) {
                if *d {
                    seen = true;
                }
                *n = seen;
            }
        } else {
            for (pi, &p_seg) in p_segs[..pn].iter().enumerate() {
                if dp[pi] && seg_matches(g_seg, p_seg, case_insensitive) {
                    next[pi + 1] = true;
                }
            }
        }
        dp = next;
    }
    dp[pn]
}

/// Returns `true` iff a canonical glob intersects any hard-denied governance
/// surface (`.github/workflows/**`, `.github/workflows`, `.qorhub/**`,
/// `.qorhub`, `AGENTS.md`) using exact case-insensitive glob intersection.
pub fn glob_overlaps_hard_denied(glob: &str) -> bool {
    is_hard_denied_path(glob)
        || HARD_DENIED_INTERSECT_TARGETS
            .iter()
            .any(|target| globs_intersect_ci(glob, target))
}

/// Conservative, fail-closed subset check for canonical globs: validates both
/// inputs fail-closed and returns `true` only when every concrete path matched
/// by `child_glob` is certain to be matched by `parent_glob`.
pub fn glob_is_subset_of(child_glob: &str, parent_glob: &str) -> bool {
    if validate_canonical_glob(child_glob).is_err()
        || validate_canonical_glob(parent_glob).is_err()
    {
        return false;
    }
    if child_glob == parent_glob {
        return true;
    }
    // If parent is "<prefix>/**", any child starting with "<prefix>/" is a subset.
    if let Some(prefix) = parent_glob.strip_suffix("/**") {
        if child_glob.len() > prefix.len()
            && child_glob.starts_with(prefix)
            && child_glob.as_bytes()[prefix.len()] == b'/'
        {
            return true;
        }
    }
    // If child has no wildcards at all (a concrete path), check direct match.
    !child_glob.contains('*') && glob_matches_path(parent_glob, child_glob)
}

/// Validate a single mandate's fail-closed policy invariants.
pub fn check_mandate_policy(m: &MandateScope<'_>) -> Result<(), MandateError> {
    if m.mandate_id.is_empty() || m.issuer_did.is_empty() || m.audience_agent_did.is_empty() {
        return Err(MandateError::SchemaInvalid);
    }
    if m.expires_at_unix_s <= m.issued_at_unix_s {
        return Err(MandateError::ValidityWindowWidened);
    }
    if m.allow_delete {
        return Err(MandateError::DeleteNotAllowed);
    }
    for g in m.fs_write_globs {
        validate_canonical_glob(g)?;
        if glob_overlaps_hard_denied(g) {
            return Err(MandateError::HardDeniedPath);
        }
    }
    for g in m.fs_deny_globs {
        validate_canonical_glob(g)?;
    }
    Ok(())
}

/// Validate a root mandate under the default zero-spend policy
/// (`max_usd_cents == 0`, `allow_delete == false`, no `parent_mandate_sha256`).
pub fn check_root_mandate(m: &MandateScope<'_>) -> Result<(), MandateError> {
    if m.parent_mandate_sha256.is_some() {
        return Err(MandateError::EmptyChain);
    }
    check_mandate_policy(m)?;
    if m.max_usd_cents != 0 {
        return Err(MandateError::DefaultSpendNonZero);
    }
    Ok(())
}

/// Verify that `child` is a strict, fail-closed attenuation of `parent`
/// bound to `parent_sha256_hex`:
/// 1. Both parent and child pass canonical glob validation, hard-deny
///    enforcement (`.github/workflows/**`, `.qorhub/**`, `AGENTS.md`),
///    and `allow_delete: false`.
/// 2. `child.parent_mandate_sha256 == Some(parent_sha256_hex)` (64 lowercase hex).
/// 3. Identity continuity (`issuer_did`, `audience_agent_did`).
/// 4. Validity window shrinkage (`child ⊆ parent`).
/// 5. Strict `max_hop_depth` decrement (`parent.max_hop_depth > 0` and
///    `child.max_hop_depth < parent.max_hop_depth`).
/// 6. Spend ceiling non-widening (`child.max_usd_cents <= parent.max_usd_cents`,
///    defaulting to `0`).
/// 7. Write scope subset (`child.fs_write_globs ⊆ parent.fs_write_globs`) and
///    deny scope superset (`parent.fs_deny_globs ⊆ child.fs_deny_globs`).
pub fn check_attenuation(
    parent: &MandateScope<'_>,
    child: &MandateScope<'_>,
    parent_sha256_hex: &str,
) -> Result<(), MandateError> {
    check_mandate_policy(parent)?;
    check_mandate_policy(child)?;

    if !is_hex64(parent_sha256_hex) {
        return Err(MandateError::ParentHashMismatch);
    }
    match child.parent_mandate_sha256 {
        Some(h) if h == parent_sha256_hex => {}
        _ => return Err(MandateError::ParentHashMismatch),
    }

    if child.issuer_did != parent.issuer_did
        || child.audience_agent_did != parent.audience_agent_did
    {
        return Err(MandateError::IdentityMismatch);
    }

    if child.issued_at_unix_s < parent.issued_at_unix_s
        || child.expires_at_unix_s > parent.expires_at_unix_s
    {
        return Err(MandateError::ValidityWindowWidened);
    }

    if parent.max_hop_depth == 0 {
        return Err(MandateError::HopDepthExhausted);
    }
    if child.max_hop_depth >= parent.max_hop_depth {
        return Err(MandateError::HopDepthNotDecremented);
    }

    if child.max_usd_cents > parent.max_usd_cents {
        return Err(MandateError::SpendLimitWidened);
    }

    for cg in child.fs_write_globs {
        if !parent.fs_write_globs.iter().any(|pg| glob_is_subset_of(cg, pg)) {
            return Err(MandateError::WriteScopeWidened);
        }
    }

    for pg in parent.fs_deny_globs {
        if !child.fs_deny_globs.contains(pg) {
            return Err(MandateError::DenyScopeShrank);
        }
    }

    Ok(())
}

/// Check whether a canonical relative path is permitted for writing by `m`.
pub fn check_path_allowed(m: &MandateScope<'_>, rel_path: &str) -> Result<(), MandateError> {
    validate_canonical_rel_path(rel_path)?;
    if is_hard_denied_path(rel_path) {
        return Err(MandateError::HardDeniedPath);
    }
    for dg in m.fs_deny_globs {
        if glob_matches_path(dg, rel_path) {
            return Err(MandateError::PathOutsideMandate);
        }
    }
    if m.fs_write_globs.iter().any(|wg| glob_matches_path(wg, rel_path)) {
        Ok(())
    } else {
        Err(MandateError::PathOutsideMandate)
    }
}

/// Extract the static directory prefix of a canonical glob (every leading
/// segment before the first segment containing `*`). Returns `None` if the
/// very first segment contains a wildcard.
pub fn glob_static_prefix(glob: &str) -> Option<&str> {
    let mut end = 0usize;
    let mut count = 0usize;
    for seg in glob.split('/') {
        if seg.contains('*') {
            break;
        }
        if count > 0 {
            end += 1; // '/'
        }
        end += seg.len();
        count += 1;
    }
    if count == 0 {
        None
    } else {
        Some(&glob[..end])
    }
}

// ---------------------------------------------------------------------------
// Owned JSON parsing & full `parent_mandate_sha256` chain replay (alloc)
// ---------------------------------------------------------------------------

#[cfg(feature = "alloc")]
mod alloc_chain {
    use super::*;
    use crate::jcs::{canonicalize, sha256_hex, Value};

    /// Owned, parsed `qor.mandate.v1` scope extracted from a canonical JSON `Value`.
    #[derive(Clone, Debug, Eq, PartialEq)]
    pub struct OwnedMandate {
        pub mandate_id: String,
        pub issuer_did: String,
        pub audience_agent_did: String,
        pub issued_at_unix_s: u64,
        pub expires_at_unix_s: u64,
        pub parent_mandate_sha256: Option<String>,
        pub fs_write_globs: Vec<String>,
        pub fs_deny_globs: Vec<String>,
        pub allow_delete: bool,
        pub max_hop_depth: u32,
        pub max_usd_cents: u64,
        pub canonical_sha256: String,
    }

    fn req_str<'a>(v: &'a Value, key: &str) -> Result<&'a str, MandateError> {
        v.get(key)
            .and_then(Value::as_str)
            .ok_or(MandateError::SchemaInvalid)
    }

    fn req_u64(v: &Value, key: &str) -> Result<u64, MandateError> {
        match v.get(key) {
            Some(Value::String(s)) => {
                if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
                    return Err(MandateError::SchemaInvalid);
                }
                s.parse::<u64>().map_err(|_| MandateError::SchemaInvalid)
            }
            Some(Value::Int(i)) if *i >= 0 => Ok(*i as u64),
            _ => Err(MandateError::SchemaInvalid),
        }
    }

    fn opt_u64_default_zero(v: &Value, key: &str) -> Result<u64, MandateError> {
        match v.get(key) {
            None | Some(Value::Null) => Ok(0),
            Some(Value::String(s)) => {
                if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
                    return Err(MandateError::SchemaInvalid);
                }
                s.parse::<u64>().map_err(|_| MandateError::SchemaInvalid)
            }
            Some(Value::Int(i)) if *i >= 0 => Ok(*i as u64),
            _ => Err(MandateError::SchemaInvalid),
        }
    }

    fn opt_u32(v: &Value, key: &str, default_val: u32) -> Result<u32, MandateError> {
        match v.get(key) {
            None | Some(Value::Null) => Ok(default_val),
            Some(Value::String(s)) => {
                if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
                    return Err(MandateError::SchemaInvalid);
                }
                s.parse::<u32>().map_err(|_| MandateError::SchemaInvalid)
            }
            Some(Value::Int(i)) if *i >= 0 && *i <= u32::MAX as i64 => Ok(*i as u32),
            _ => Err(MandateError::SchemaInvalid),
        }
    }

    fn opt_bool_default_false(v: &Value, key: &str) -> Result<bool, MandateError> {
        match v.get(key) {
            None | Some(Value::Null) => Ok(false),
            Some(Value::Bool(b)) => Ok(*b),
            _ => Err(MandateError::SchemaInvalid),
        }
    }

    fn req_str_vec(v: &Value, key: &str) -> Result<Vec<String>, MandateError> {
        let arr = v
            .get(key)
            .and_then(Value::as_array)
            .ok_or(MandateError::SchemaInvalid)?;
        let mut out = Vec::with_capacity(arr.len());
        for item in arr {
            let s = item.as_str().ok_or(MandateError::SchemaInvalid)?;
            out.push(String::from(s));
        }
        Ok(out)
    }

    /// Parse a `qor.mandate.v1` JSON document into an `OwnedMandate`,
    /// computing its `Qor-JCS-v2` canonical SHA-256 digest.
    pub fn parse_mandate_v1(doc: &Value) -> Result<OwnedMandate, MandateError> {
        if doc.get("schema").and_then(Value::as_str) != Some("qor.mandate.v1") {
            return Err(MandateError::SchemaInvalid);
        }
        let caps = doc.get("capabilities").ok_or(MandateError::SchemaInvalid)?;
        let fs_write_globs = req_str_vec(caps, "fs_write_globs")?;
        let fs_deny_globs = req_str_vec(caps, "fs_deny_globs")?;
        let allow_delete = match caps.get("allow_delete") {
            None | Some(Value::Null) => opt_bool_default_false(doc, "allow_delete")?,
            _ => opt_bool_default_false(caps, "allow_delete")?,
        };
        let max_hop_depth = match caps.get("max_hop_depth") {
            None | Some(Value::Null) => opt_u32(doc, "max_hop_depth", 0)?,
            _ => opt_u32(caps, "max_hop_depth", 0)?,
        };
        let max_usd_cents = match caps.get("max_usd_cents") {
            None | Some(Value::Null) => opt_u64_default_zero(doc, "max_usd_cents")?,
            _ => opt_u64_default_zero(caps, "max_usd_cents")?,
        };
        let parent_mandate_sha256 = match doc.get("parent_mandate_sha256") {
            None | Some(Value::Null) => None,
            Some(Value::String(s)) => {
                if !is_hex64(s) {
                    return Err(MandateError::ParentHashMismatch);
                }
                Some(s.clone())
            }
            _ => return Err(MandateError::SchemaInvalid),
        };
        let canonical_sha256 = sha256_hex(&canonicalize(doc));
        Ok(OwnedMandate {
            mandate_id: String::from(req_str(doc, "mandate_id")?),
            issuer_did: String::from(req_str(doc, "issuer_did")?),
            audience_agent_did: String::from(req_str(doc, "audience_agent_did")?),
            issued_at_unix_s: req_u64(doc, "issued_at_unix_s")?,
            expires_at_unix_s: req_u64(doc, "expires_at_unix_s")?,
            parent_mandate_sha256,
            fs_write_globs,
            fs_deny_globs,
            allow_delete,
            max_hop_depth,
            max_usd_cents,
            canonical_sha256,
        })
    }

    fn as_scope<'a>(
        m: &'a OwnedMandate,
        w_refs: &'a [&'a str],
        d_refs: &'a [&'a str],
    ) -> MandateScope<'a> {
        MandateScope {
            mandate_id: &m.mandate_id,
            issuer_did: &m.issuer_did,
            audience_agent_did: &m.audience_agent_did,
            issued_at_unix_s: m.issued_at_unix_s,
            expires_at_unix_s: m.expires_at_unix_s,
            parent_mandate_sha256: m.parent_mandate_sha256.as_deref(),
            fs_write_globs: w_refs,
            fs_deny_globs: d_refs,
            allow_delete: m.allow_delete,
            max_hop_depth: m.max_hop_depth,
            max_usd_cents: m.max_usd_cents,
        }
    }

    /// Replay the entire `parent_mandate_sha256` delegation chain from root
    /// (`chain[0]`) to leaf (`chain[chain.len() - 1]`), enforcing every
    /// attenuation rule on every hop and verifying that every PR diff path is
    /// permitted by the attenuated leaf mandate (and by monotonicity, every
    /// ancestor mandate) with zero hard-denied path violations.
    pub fn replay_mandate_chain_against_paths(
        chain: &[Value],
        diff_paths: &[&str],
    ) -> Result<OwnedMandate, MandateError> {
        if chain.is_empty() {
            return Err(MandateError::EmptyChain);
        }
        if chain.len() > MAX_MANDATE_CHAIN_DEPTH {
            return Err(MandateError::ChainDepthExceeded);
        }

        let mut parsed: Vec<OwnedMandate> = Vec::with_capacity(chain.len());
        for doc in chain {
            let m = parse_mandate_v1(doc)?;
            if parsed.iter().any(|prev| prev.mandate_id == m.mandate_id) {
                return Err(MandateError::DuplicateMandateId);
            }
            parsed.push(m);
        }

        // Validate root under default zero-spend policy.
        {
            let root = &parsed[0];
            let rw: Vec<&str> = root.fs_write_globs.iter().map(String::as_str).collect();
            let rd: Vec<&str> = root.fs_deny_globs.iter().map(String::as_str).collect();
            let root_scope = as_scope(root, &rw, &rd);
            check_root_mandate(&root_scope)?;
        }

        // Replay every hop parent -> child.
        for pair in parsed.windows(2) {
            let parent = &pair[0];
            let child = &pair[1];
            let pw: Vec<&str> = parent.fs_write_globs.iter().map(String::as_str).collect();
            let pd: Vec<&str> = parent.fs_deny_globs.iter().map(String::as_str).collect();
            let cw: Vec<&str> = child.fs_write_globs.iter().map(String::as_str).collect();
            let cd: Vec<&str> = child.fs_deny_globs.iter().map(String::as_str).collect();
            let p_scope = as_scope(parent, &pw, &pd);
            let c_scope = as_scope(child, &cw, &cd);
            check_attenuation(&p_scope, &c_scope, &parent.canonical_sha256)?;
        }

        // Check every PR diff path against the leaf (and all ancestors).
        let leaf = parsed.last().unwrap();
        let lw: Vec<&str> = leaf.fs_write_globs.iter().map(String::as_str).collect();
        let ld: Vec<&str> = leaf.fs_deny_globs.iter().map(String::as_str).collect();
        let leaf_scope = as_scope(leaf, &lw, &ld);
        for path in diff_paths {
            check_path_allowed(&leaf_scope, path)?;
        }

        Ok(leaf.clone())
    }
}

#[cfg(feature = "alloc")]
pub use alloc_chain::{parse_mandate_v1, replay_mandate_chain_against_paths, OwnedMandate};

#[cfg(test)]
mod tests {
    use super::*;

    const PARENT_SHA: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

    fn base_parent<'a>() -> MandateScope<'a> {
        MandateScope {
            mandate_id: "m-root",
            issuer_did: "did:qor:owner",
            audience_agent_did: "did:qor:builder",
            issued_at_unix_s: 1_700_000_000,
            expires_at_unix_s: 1_700_003_600,
            parent_mandate_sha256: None,
            fs_write_globs: &["crates/qor-witnessd/**"],
            fs_deny_globs: &[".github/workflows/**", ".qorhub/**", "AGENTS.md"],
            allow_delete: false,
            max_hop_depth: 3,
            max_usd_cents: 0,
        }
    }

    fn base_child<'a>() -> MandateScope<'a> {
        MandateScope {
            mandate_id: "m-child",
            issuer_did: "did:qor:owner",
            audience_agent_did: "did:qor:builder",
            issued_at_unix_s: 1_700_000_100,
            expires_at_unix_s: 1_700_001_800,
            parent_mandate_sha256: Some(PARENT_SHA),
            fs_write_globs: &["crates/qor-witnessd/src/**"],
            fs_deny_globs: &[".github/workflows/**", ".qorhub/**", "AGENTS.md"],
            allow_delete: false,
            max_hop_depth: 2,
            max_usd_cents: 0,
        }
    }

    #[test]
    fn attenuation_valid_narrowing_passes() {
        assert_eq!(check_attenuation(&base_parent(), &base_child(), PARENT_SHA), Ok(()));
    }

    #[test]
    fn rejects_non_canonical_globs_colon_and_unicode_control_bidi() {
        for bad in [
            "",
            "../crates/**",
            "crates/../etc/**",
            "./crates/**",
            "/crates/**",
            "crates/foo/",
            "crates//foo/**",
            "crates\\foo/**",
            "crates/***/foo",
            "crates/a**b/**",
            "crates/**/**",
            "crates/foo?.rs",
            "crates/[a-z].rs",
            "crates/{a,b}.rs",
            "C:crates/foo.rs",
            "crates/a:b.rs",
            "crates/\u{0085}evil/**",
            "crates/\u{202E}evil.rs",
            "crates/\u{2066}evil/**",
        ] {
            assert_eq!(
                validate_canonical_glob(bad),
                Err(MandateError::NonCanonicalGlob),
                "expected NonCanonicalGlob for {bad:?}"
            );
        }

        for bad_path in [
            "C:foo.rs",
            "crates/\u{202E}evil.rs",
            "crates/\u{0085}ctrl.rs",
            "crates/\u{061C}bidi.rs",
        ] {
            assert_eq!(
                validate_canonical_rel_path(bad_path),
                Err(MandateError::NonCanonicalPath),
                "expected NonCanonicalPath for {bad_path:?}"
            );
        }
    }

    #[test]
    fn rejects_hard_denied_globs_via_exact_intersection() {
        for bad in [
            ".github/workflows/**",
            ".github/workflows/ci.yml",
            ".github/work*/deploy.yml",
            ".GITHUB/WORK*/**",
            ".github/*",
            ".github/**",
            ".qorhub/**",
            ".qorhub/sod-policy.json",
            ".qor*/config.toml",
            "AGENTS.md",
            "agents.md",
            "*.md",
            "**",
            "*",
        ] {
            let mut c = base_child();
            let write = [bad];
            c.fs_write_globs = &write;
            assert_eq!(
                check_mandate_policy(&c),
                Err(MandateError::HardDeniedPath),
                "expected HardDeniedPath for {bad:?}"
            );
        }
    }

    #[test]
    fn glob_is_subset_of_validates_both_inputs_fail_closed() {
        assert!(!glob_is_subset_of("crates/../etc/**", "crates/**"));
        assert!(!glob_is_subset_of("crates/foo/**", "crates/***/**"));
        assert!(!glob_is_subset_of("C:crates/foo.rs", "crates/**"));
        assert!(glob_is_subset_of("crates/qor-witnessd/src/**", "crates/qor-witnessd/**"));
    }

    #[test]
    fn rejects_allow_delete_true() {
        let mut c = base_child();
        c.allow_delete = true;
        assert_eq!(
            check_attenuation(&base_parent(), &c, PARENT_SHA),
            Err(MandateError::DeleteNotAllowed)
        );
    }

    #[test]
    fn rejects_hop_depth_not_decremented_or_exhausted() {
        let mut c = base_child();
        c.max_hop_depth = 3;
        assert_eq!(
            check_attenuation(&base_parent(), &c, PARENT_SHA),
            Err(MandateError::HopDepthNotDecremented)
        );

        let mut p = base_parent();
        p.max_hop_depth = 0;
        c.max_hop_depth = 0;
        assert_eq!(
            check_attenuation(&p, &c, PARENT_SHA),
            Err(MandateError::HopDepthExhausted)
        );
    }

    #[test]
    fn rejects_spend_widening_and_nonzero_root_default() {
        let mut c = base_child();
        c.max_usd_cents = 1;
        assert_eq!(
            check_attenuation(&base_parent(), &c, PARENT_SHA),
            Err(MandateError::SpendLimitWidened)
        );

        let mut r = base_parent();
        r.max_usd_cents = 100;
        assert_eq!(check_root_mandate(&r), Err(MandateError::DefaultSpendNonZero));
    }

    #[test]
    fn rejects_write_widening_and_deny_shrinking() {
        let mut c = base_child();
        let wide = ["crates/**"];
        c.fs_write_globs = &wide;
        assert_eq!(
            check_attenuation(&base_parent(), &c, PARENT_SHA),
            Err(MandateError::WriteScopeWidened)
        );

        let mut c2 = base_child();
        let shrunk = [".github/workflows/**"];
        c2.fs_deny_globs = &shrunk;
        assert_eq!(
            check_attenuation(&base_parent(), &c2, PARENT_SHA),
            Err(MandateError::DenyScopeShrank)
        );
    }
}
