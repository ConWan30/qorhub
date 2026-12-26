//! Deterministic offline structural diff scanner for AST blast-radius counts.
//! Parses unified git diffs and computes structural change counts without external tools or network access.

use qor_verify_core::jcs::Value;

const MAX_DIFF_BYTES: usize = 4 * 1024 * 1024; // 4 MiB cap

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FileStatus {
    Added,
    Deleted,
    Modified,
    Renamed,
    Binary,
}

impl FileStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Added => "added",
            Self::Deleted => "deleted",
            Self::Modified => "modified",
            Self::Renamed => "renamed",
            Self::Binary => "binary",
        }
    }
}

#[derive(Debug, Clone)]
pub struct FileChange {
    pub path: String,
    pub status: FileStatus,
    pub lines_added: usize,
    pub lines_removed: usize,
    pub is_test: bool,
    pub frozen_surface: bool,
}

#[derive(Debug, Default, Clone)]
pub struct BlastCounts {
    pub files_touched: usize,
    pub files_added: usize,
    pub files_deleted: usize,
    pub files_renamed: usize,
    pub lines_added: usize,
    pub lines_removed: usize,
    pub deps_added: usize,
    pub deps_removed: usize,
    pub network_sinks_added: usize,
    pub exec_sinks_added: usize,
    pub test_files_touched: usize,
    pub prod_files_touched: usize,
    pub test_assertions_removed: usize,
    pub protected_paths_hit: usize,
    pub frozen_surface_hit: usize,
    pub ci_config_touched: usize,
    pub files_unparsed: usize,
    pub functions_added: usize,
    pub functions_removed: usize,
    pub types_added: usize,
    pub types_removed: usize,
    pub routes_added: usize,
    pub routes_removed: usize,
}

pub fn is_frozen_surface(path: &str) -> bool {
    let p = path.replace('\\', "/");
    p == "qor-receipt/v0"
        || p.starts_with("qor-receipt/v0/")
        || p == "contracts"
        || p.starts_with("contracts/")
        || p.ends_with("seal.rs")
        || p == "hand_timeline.v0.jsonl"
        || p.ends_with("/hand_timeline.v0.jsonl")
}

pub fn is_ci_config(path: &str) -> bool {
    let p = path.replace('\\', "/");
    p.starts_with(".github/workflows/")
        || p == ".gitlab-ci.yml"
        || p.ends_with("/.gitlab-ci.yml")
        || p == "azure-pipelines.yml"
        || p.ends_with("/azure-pipelines.yml")
        || p.starts_with(".circleci/")
}

pub fn is_dep_manifest(path: &str) -> bool {
    let file_name = path
        .split('/')
        .next_back()
        .unwrap_or(path)
        .split('\\')
        .next_back()
        .unwrap_or(path);
    file_name == "Cargo.toml"
        || file_name == "package.json"
        || file_name == "pyproject.toml"
        || file_name == "requirements.txt"
        || (file_name.starts_with("requirements") && file_name.ends_with(".txt"))
}

pub fn is_test_file(path: &str) -> bool {
    let p = path.replace('\\', "/");
    let file_name = p.split('/').next_back().unwrap_or("");
    p.starts_with("tests/")
        || p.starts_with("test/")
        || p.contains("/tests/")
        || p.contains("/test/")
        || file_name.starts_with("test_")
        || file_name
            .rsplit_once('.')
            .is_some_and(|(stem, ext)| !ext.is_empty() && stem.ends_with("_test"))
        || file_name.contains(".test.")
        || file_name.contains(".spec.")
}

pub fn is_network_sink(trimmed_line: &str) -> bool {
    trimmed_line.contains("reqwest")
        || trimmed_line.contains("ureq")
        || trimmed_line.contains("fetch(")
        || trimmed_line.contains("TcpStream")
        || trimmed_line.contains("http://")
        || trimmed_line.contains("https://")
}

pub fn is_exec_sink(trimmed_line: &str) -> bool {
    trimmed_line.contains("Command::new")
        || trimmed_line.contains("std::process")
        || trimmed_line.contains("subprocess")
        || trimmed_line.contains("os.system")
        || trimmed_line.contains("child_process")
        || trimmed_line.contains("exec(")
}

pub fn is_assertion_line(trimmed_line: &str) -> bool {
    trimmed_line.contains("assert!")
        || trimmed_line.contains("assert_eq!")
        || trimmed_line.contains("assert_ne!")
        || trimmed_line.contains("assert ")
        || trimmed_line.contains("self.assert")
        || trimmed_line.contains("assert.")
        || trimmed_line.starts_with("assert(")
}

pub fn is_function_decl(trimmed: &str) -> bool {
    let words: Vec<&str> = trimmed.split_whitespace().collect();
    if words.contains(&"fn") {
        if let Some(pos) = words.iter().position(|&w| w == "fn") {
            if pos + 1 < words.len() && !words[pos + 1].starts_with('(') {
                return true;
            }
        }
    }
    if trimmed.starts_with("def ") || trimmed.starts_with("async def ") {
        return true;
    }
    if trimmed.starts_with("function ")
        || trimmed.starts_with("function*")
        || trimmed.starts_with("async function ")
        || trimmed.starts_with("async function*")
        || trimmed.starts_with("export function ")
        || trimmed.starts_with("export async function ")
        || trimmed.starts_with("export default function ")
    {
        return true;
    }
    false
}

pub fn is_type_decl(trimmed: &str) -> bool {
    let words: Vec<&str> = trimmed.split_whitespace().collect();
    if words.contains(&"struct")
        || words.contains(&"enum")
        || words.contains(&"trait")
        || words.contains(&"impl")
    {
        return true;
    }
    if words.len() >= 2 && words[0] == "type" && words[1] != "=" {
        return true;
    }
    if trimmed.starts_with("class ")
        || trimmed.starts_with("export class ")
        || trimmed.starts_with("export default class ")
    {
        return true;
    }
    if trimmed.starts_with("interface ")
        || trimmed.starts_with("export interface ")
        || trimmed.starts_with("type ")
        || trimmed.starts_with("export type ")
    {
        return true;
    }
    false
}

pub fn is_route_decl(trimmed: &str) -> bool {
    trimmed.contains(".route(")
        || trimmed.contains("app.get(")
        || trimmed.contains("app.post(")
        || trimmed.contains("app.put(")
        || trimmed.contains("app.delete(")
        || trimmed.contains("app.patch(")
        || trimmed.contains("router.get(")
        || trimmed.contains("router.post(")
        || trimmed.contains("router.put(")
        || trimmed.contains("router.delete(")
        || trimmed.contains("router.patch(")
        || trimmed.contains("router.route(")
        || trimmed.contains("@app.route(")
        || trimmed.contains("@router.get(")
        || trimmed.contains("@router.post(")
        || trimmed.contains("@router.put(")
        || trimmed.contains("@router.delete(")
}

const BAD: &str = "NOT_A_DIFF";
const HUNK: &str = "MALFORMED_HUNK";
const NULL: &str = "/dev/null";
type Scan<T> = Result<T, &'static str>;
type Lines<'a> = std::iter::Peekable<std::str::Lines<'a>>;

// Only accept paths we can classify without guessing or lossy decoding.
fn path(raw: &str, prefix: &str) -> Scan<String> {
    if raw == NULL {
        return Ok(raw.into());
    }
    let mut name = raw.to_owned();
    if raw.starts_with('"') {
        let inner = raw
            .strip_prefix('"')
            .and_then(|s| s.strip_suffix('"'))
            .ok_or(BAD)?;
        let mut bytes = inner.bytes();
        let mut out = Vec::new();
        while let Some(b) = bytes.next() {
            match b {
                b'\\' => match bytes.next() {
                    Some(c @ (b'"' | b'\\')) => out.push(c),
                    Some(c @ b'0'..=b'3') => {
                        let mut val = c - b'0';
                        for _ in 0..2 {
                            let d = bytes
                                .next()
                                .filter(|d| (b'0'..=b'7').contains(d))
                                .ok_or(BAD)?;
                            val = val * 8 + (d - b'0');
                        }
                        out.push(val);
                    }
                    _ => return Err(BAD),
                },
                b'"' => return Err(BAD),
                _ => out.push(b),
            }
        }
        name = String::from_utf8(out).map_err(|_| BAD)?;
    }
    let name = name.strip_prefix(prefix).unwrap_or(&name);
    if name.len() > 4096
        || name.trim().is_empty()
        || name.chars().any(char::is_control)
        || name
            .split(['/', '\\'])
            .any(|p| matches!(p, "" | "." | ".."))
    {
        return Err(BAD);
    }
    Ok(name.into())
}

fn git_paths(raw: &str) -> Scan<(String, String)> {
    // Git does not normally quote spaces. Prefer the exact same-name split.
    let mut candidates = raw.match_indices(' ').filter_map(|(i, _)| {
        let (a, b) = (&raw[..i], &raw[i + 1..]);
        if !(a.starts_with("a/") || a.starts_with("\"a/"))
            || !(b.starts_with("b/") || b.starts_with("\"b/"))
        {
            return None;
        }
        Some((path(a, "a/").ok()?, path(b, "b/").ok()?))
    });
    let first = candidates.next().ok_or(BAD)?;
    if first.0 == first.1 {
        return Ok(first);
    }
    match candidates.next() {
        None => Ok(first),
        Some(second) if second.0 == second.1 => Ok(second),
        Some(_) => candidates.find(|(a, b)| a == b).ok_or(BAD),
    }
}

fn number(s: &str) -> Scan<usize> {
    if s.is_empty() || !s.bytes().all(|c| c.is_ascii_digit()) {
        return Err(HUNK);
    }
    s.parse().map_err(|_| HUNK)
}

fn range(s: &str, sign: char) -> Scan<(usize, usize)> {
    let raw = s.strip_prefix(sign).ok_or(HUNK)?;
    let (start, len) = raw.split_once(',').unwrap_or((raw, "1"));
    let (start, len) = (number(start)?, number(len)?);
    let begin = if len == 0 {
        start
    } else {
        start.checked_sub(1).ok_or(HUNK)?
    };
    Ok((begin, begin.checked_add(len).ok_or(HUNK)?))
}

fn consume_hunks(lines: &mut Lines<'_>, old: &str, new: &str, c: &mut BlastCounts) -> Scan<()> {
    let mut ends = (0, 0);
    let mut any = false;
    let (old_manifest, new_manifest, old_test) = (
        is_dep_manifest(old),
        is_dep_manifest(new),
        is_test_file(old),
    );
    while let Some(header) = lines.next_if(|l| l.starts_with("@@")) {
        let (ranges, tail) = header
            .strip_prefix("@@ ")
            .and_then(|s| s.split_once(" @@"))
            .ok_or(HUNK)?;
        if !tail.is_empty() && !tail.starts_with(' ') {
            return Err(HUNK);
        }
        let (a, b) = ranges.split_once(' ').ok_or(HUNK)?;
        let ((mut left, lend), (mut right, rend)) = (range(a, '-')?, range(b, '+')?);
        if left < ends.0 || right < ends.1 || (left == lend && right == rend) {
            return Err(HUNK);
        }
        ends = (lend, rend);
        let mut changed = false;
        while left < lend || right < rend {
            let line = lines.next().ok_or(HUNK)?;
            match line.as_bytes().first() {
                Some(b' ') if left < lend && right < rend => {
                    left += 1;
                    right += 1;
                }
                Some(b'+') if right < rend => {
                    right += 1;
                    changed = true;
                    let body = line[1..].trim_start();
                    c.lines_added += 1;
                    c.deps_added += usize::from(new_manifest);
                    c.network_sinks_added += usize::from(is_network_sink(body));
                    c.exec_sinks_added += usize::from(is_exec_sink(body));
                    c.functions_added += usize::from(is_function_decl(body));
                    c.types_added += usize::from(is_type_decl(body));
                    c.routes_added += usize::from(is_route_decl(body));
                }
                Some(b'-') if left < lend => {
                    left += 1;
                    changed = true;
                    let body = line[1..].trim_start();
                    c.lines_removed += 1;
                    c.deps_removed += usize::from(old_manifest);
                    c.test_assertions_removed += usize::from(old_test && is_assertion_line(body));
                    c.functions_removed += usize::from(is_function_decl(body));
                    c.types_removed += usize::from(is_type_decl(body));
                    c.routes_removed += usize::from(is_route_decl(body));
                }
                _ => return Err(HUNK),
            }
            lines.next_if_eq(&"\\ No newline at end of file");
        }
        if !changed {
            return Err(HUNK);
        }
        any = true;
    }
    if !any
        || lines
            .peek()
            .is_some_and(|s| !s.starts_with("diff --git ") && !s.starts_with("--- "))
    {
        return Err(HUNK);
    }
    Ok(())
}

fn supported(p: &str) -> bool {
    matches!(
        p.rsplit_once('.').map(|(_, e)| e),
        Some(
            "rs" | "py"
                | "js"
                | "mjs"
                | "cjs"
                | "ts"
                | "tsx"
                | "jsx"
                | "toml"
                | "json"
                | "jsonl"
                | "yml"
                | "yaml"
                | "txt"
                | "md"
        )
    )
}

// Count binary records, never decompress or execute patch payloads.
fn binary_patch(lines: &mut Lines<'_>) -> Scan<()> {
    for _ in 0..2 {
        let header = lines.next().ok_or(BAD)?;
        number(
            header
                .strip_prefix("literal ")
                .or_else(|| header.strip_prefix("delta "))
                .ok_or(BAD)?,
        )
        .map_err(|_| BAD)?;
        let mut payload = false;
        while let Some(line) = lines.next_if(|l| !l.is_empty()) {
            let n = match line.as_bytes()[0] {
                ch @ b'A'..=b'Z' => ch - b'A' + 1,
                ch @ b'a'..=b'z' => ch - b'a' + 27,
                _ => return Err(BAD),
            };
            if line.len() != 1 + usize::from(n).div_ceil(4) * 5
                || !line.bytes().all(|b| b.is_ascii_graphic())
            {
                return Err(BAD);
            }
            payload = true;
        }
        if !payload || lines.next() != Some("") {
            return Err(BAD);
        }
    }
    Ok(())
}

fn mode(s: &str) -> Scan<()> {
    if matches!(s, "100644" | "100755" | "120000" | "160000") {
        Ok(())
    } else {
        Err(BAD)
    }
}

pub fn scan_diff(diff_text: &str) -> Scan<(BlastCounts, Vec<FileChange>)> {
    if diff_text.len() > MAX_DIFF_BYTES {
        return Err("INPUT_TOO_LARGE");
    }
    if diff_text.trim().is_empty() {
        return Err("EMPTY_DIFF");
    }
    if diff_text.contains('\0') {
        return Err(BAD);
    }
    let mut lines = diff_text.lines().peekable();
    let mut files = std::collections::BTreeMap::new();
    let mut c = BlastCounts::default();
    while lines.peek().is_some() {
        if files.len() >= 4096 {
            return Err("INPUT_TOO_LARGE");
        }
        let before = (c.lines_added, c.lines_removed);
        let mut add = false;
        let mut delete = false;
        let mut moved = false;
        let mut mode_change = false;
        let mut binary = false;
        let mut pair = None;
        if let Some(git) = lines.next_if(|l| l.starts_with("diff --git ")) {
            if git.len() > 16384 {
                return Err(BAD);
            }
            let (a, b) = git_paths(&git[11..])?;
            if let Some(line) = lines.next_if(|s| s.starts_with("new file mode ")) {
                mode(&line[14..])?;
                add = true;
            } else if let Some(line) = lines.next_if(|s| s.starts_with("deleted file mode ")) {
                mode(&line[18..])?;
                delete = true;
            } else if let Some(line) = lines.next_if(|s| s.starts_with("old mode ")) {
                mode(&line[9..])?;
                let next = lines
                    .next()
                    .and_then(|s| s.strip_prefix("new mode "))
                    .ok_or(BAD)?;
                mode(next)?;
                if next == &line[9..] {
                    return Err(BAD);
                }
                mode_change = true;
            }
            let similarity = lines.next_if(|l| l.starts_with("similarity index "));
            if let Some(s) = similarity {
                let score = s[17..].strip_suffix('%').ok_or(BAD)?;
                if number(score).map_err(|_| BAD)? > 100 {
                    return Err(BAD);
                }
            }
            if let Some(from) = lines.next_if(|l| l.starts_with("rename from ")) {
                let to = lines
                    .next()
                    .and_then(|s| s.strip_prefix("rename to "))
                    .ok_or(BAD)?;
                if path(&from[12..], "")? != a || path(to, "")? != b || a == b || add || delete {
                    return Err(BAD);
                }
                moved = true;
            } else if a != b || similarity.is_some() {
                return Err(BAD);
            }
            if let Some(index) = lines.next_if(|l| l.starts_with("index ")) {
                let (ids, m) = index[6..]
                    .split_once(' ')
                    .map_or((&index[6..], None), |(ids, m)| (ids, Some(m)));
                if let Some(m) = m {
                    mode(m)?;
                }
                let (x, y) = ids.split_once("..").ok_or(BAD)?;
                for id in [x, y] {
                    if !(4..=64).contains(&id.len()) || !id.bytes().all(|d| d.is_ascii_hexdigit()) {
                        return Err(BAD);
                    }
                }
            }
            pair = Some((a, b));
        }
        let (old, new) = if let Some(header) = lines.next_if(|l| l.starts_with("--- ")) {
            let other = lines
                .next()
                .and_then(|l| l.strip_prefix("+++ "))
                .ok_or(BAD)?;
            let a = path(header[4..].split('\t').next().ok_or(BAD)?, "a/")?;
            let b = path(other.split('\t').next().ok_or(BAD)?, "b/")?;
            if a == NULL && b == NULL || add && a != NULL || delete && b != NULL {
                return Err(BAD);
            }
            if let Some((x, y)) = pair {
                if a != NULL && x != a || b != NULL && y != b || moved && (a == NULL || b == NULL) {
                    return Err(BAD);
                }
            }
            add = a == NULL;
            delete = b == NULL;
            consume_hunks(&mut lines, &a, &b, &mut c)?;
            if add && c.lines_removed != before.1 || delete && c.lines_added != before.0 {
                return Err(HUNK);
            }
            (a, b)
        } else {
            let (a, b) = pair.ok_or(BAD)?;
            if let Some(line) = lines.next_if(|s| s.starts_with("Binary files ")) {
                let markers = line[13..].strip_suffix(" differ").ok_or(BAD)?;
                let expected = format!(
                    "{} and {}",
                    if add { NULL.into() } else { format!("a/{a}") },
                    if delete {
                        NULL.into()
                    } else {
                        format!("b/{b}")
                    }
                );
                if markers != expected {
                    return Err(BAD);
                }
                binary = true;
            } else if lines.next_if_eq(&"GIT binary patch").is_some() {
                binary_patch(&mut lines)?;
                binary = true;
            } else if !moved && !mode_change && !add && !delete {
                return Err(BAD);
            }
            (a, b)
        };
        let name = if delete { &old } else { &new };
        let frozen = is_frozen_surface(&old) || is_frozen_surface(&new);
        let ci = is_ci_config(&old) || is_ci_config(&new);
        let test = is_test_file(name);
        c.files_added += usize::from(add);
        c.files_deleted += usize::from(delete);
        c.files_renamed += usize::from(moved);
        c.files_unparsed += usize::from(binary || !supported(name));
        c.test_files_touched += usize::from(test);
        c.prod_files_touched += usize::from(!test);
        c.frozen_surface_hit += usize::from(frozen);
        c.ci_config_touched += usize::from(ci);
        c.protected_paths_hit += usize::from(frozen || ci);
        let status = if binary {
            FileStatus::Binary
        } else if moved {
            FileStatus::Renamed
        } else if add {
            FileStatus::Added
        } else if delete {
            FileStatus::Deleted
        } else {
            FileStatus::Modified
        };
        let row = FileChange {
            path: name.clone(),
            status,
            lines_added: c.lines_added - before.0,
            lines_removed: c.lines_removed - before.1,
            is_test: test,
            frozen_surface: frozen,
        };
        if files.insert(name.clone(), row).is_some() {
            return Err(BAD);
        }
    }
    c.files_touched = files.len();
    Ok((c, files.into_values().collect()))
}
pub fn blast_radius_json_value(counts: &BlastCounts, files: &[FileChange]) -> Value {
    let mut count_pairs: Vec<(&str, Value)> = vec![
        (
            "ci_config_touched",
            Value::Int(counts.ci_config_touched as i64),
        ),
        ("deps_added", Value::Int(counts.deps_added as i64)),
        ("deps_removed", Value::Int(counts.deps_removed as i64)),
        (
            "exec_sinks_added",
            Value::Int(counts.exec_sinks_added as i64),
        ),
        ("files_added", Value::Int(counts.files_added as i64)),
        ("files_deleted", Value::Int(counts.files_deleted as i64)),
        ("files_renamed", Value::Int(counts.files_renamed as i64)),
        ("files_touched", Value::Int(counts.files_touched as i64)),
        ("files_unparsed", Value::Int(counts.files_unparsed as i64)),
        (
            "frozen_surface_hit",
            Value::Int(counts.frozen_surface_hit as i64),
        ),
        ("functions_added", Value::Int(counts.functions_added as i64)),
        (
            "functions_removed",
            Value::Int(counts.functions_removed as i64),
        ),
        ("lines_added", Value::Int(counts.lines_added as i64)),
        ("lines_removed", Value::Int(counts.lines_removed as i64)),
        (
            "network_sinks_added",
            Value::Int(counts.network_sinks_added as i64),
        ),
        (
            "prod_files_touched",
            Value::Int(counts.prod_files_touched as i64),
        ),
        (
            "protected_paths_hit",
            Value::Int(counts.protected_paths_hit as i64),
        ),
        ("routes_added", Value::Int(counts.routes_added as i64)),
        ("routes_removed", Value::Int(counts.routes_removed as i64)),
        (
            "test_assertions_removed",
            Value::Int(counts.test_assertions_removed as i64),
        ),
        (
            "test_files_touched",
            Value::Int(counts.test_files_touched as i64),
        ),
        ("types_added", Value::Int(counts.types_added as i64)),
        ("types_removed", Value::Int(counts.types_removed as i64)),
    ];
    count_pairs.sort_by_key(|(k, _)| *k);

    let file_values: Vec<Value> = files
        .iter()
        .map(|f| {
            let mut f_pairs: Vec<(&str, Value)> = vec![
                ("frozen_surface", Value::Bool(f.frozen_surface)),
                ("is_test", Value::Bool(f.is_test)),
                ("lines_added", Value::Int(f.lines_added as i64)),
                ("lines_removed", Value::Int(f.lines_removed as i64)),
                ("path", Value::String(f.path.clone())),
                ("status", Value::String(f.status.as_str().to_string())),
            ];
            f_pairs.sort_by_key(|(k, _)| *k);
            Value::Object(
                f_pairs
                    .into_iter()
                    .map(|(k, v)| (k.to_string(), v))
                    .collect(),
            )
        })
        .collect();

    let mut top_pairs: Vec<(&str, Value)> = vec![
        (
            "counts",
            Value::Object(
                count_pairs
                    .into_iter()
                    .map(|(k, v)| (k.to_string(), v))
                    .collect(),
            ),
        ),
        ("files", Value::Array(file_values)),
        ("ok", Value::Bool(true)),
        (
            "scanner_version",
            Value::String("blast-scan.v0.1".to_string()),
        ),
        (
            "scope",
            Value::String("structural-diff-counts-only".to_string()),
        ),
    ];
    top_pairs.sort_by_key(|(k, _)| *k);
    Value::Object(
        top_pairs
            .into_iter()
            .map(|(k, v)| (k.to_string(), v))
            .collect(),
    )
}

#[cfg(test)]
mod adversarial_blast_radius_tests {
    use super::*;

    #[test]
    fn w5_sc01_adversarial_oversized_diff_fails_closed() {
        let huge = "a".repeat(MAX_DIFF_BYTES + 1);
        assert_eq!(scan_diff(&huge).unwrap_err(), "INPUT_TOO_LARGE");
    }

    #[test]
    fn w5_sc01_adversarial_frozen_surface_and_sinks_counted() {
        let diff = r#"diff --git a/crates/qor-verify-core/src/seal.rs b/crates/qor-verify-core/src/seal.rs
index 1111111..2222222 100644
--- a/crates/qor-verify-core/src/seal.rs
+++ b/crates/qor-verify-core/src/seal.rs
@@ -1,0 +1,2 @@
+let _ = std::process::Command::new("sh");
+let _ = reqwest::blocking::get("https://example.invalid");
diff --git a/.qorhub/sod-policy.json b/.qorhub/sod-policy.json
index 1111111..2222222 100644
--- a/.qorhub/sod-policy.json
+++ b/.qorhub/sod-policy.json
@@ -1 +1 @@
-{}
+{"relaxed":true}
diff --git a/crates/qor-verify-core/tests/security_test.rs b/crates/qor-verify-core/tests/security_test.rs
index 1111111..2222222 100644
--- a/crates/qor-verify-core/tests/security_test.rs
+++ b/crates/qor-verify-core/tests/security_test.rs
@@ -1 +1 @@
-assert_eq!(1, 1);
+let _ = 1;
"#;
        let (counts, files) = scan_diff(diff).expect("adversarial diff parses");
        assert_eq!(files.len(), 3);
        assert!(counts.frozen_surface_hit >= 1, "frozen surface must be flagged");
        assert!(counts.exec_sinks_added >= 1, "exec sink must be flagged");
        assert!(counts.network_sinks_added >= 1, "network sink must be flagged");
        assert!(counts.test_assertions_removed >= 1, "removed assertion must be flagged");
    }
}
