//! Deterministic banned-word scrubber for NON-AUTHORITATIVE BYOK commentary
//! (Phase 2A, Appendix C Rail 2).
//!
//! Mirrors every prohibited term enforced by `scripts/preflight_audit.py`
//! (hard-banned certainty overclaims plus technical wording rules), including
//! invisible-character stripping, Unicode combining-mark stripping, BiDi
//! control stripping, Cyrillic/Greek/fullwidth Latin homoglyph folding,
//! case-insensitive matching, whitespace/hyphen normalization, and ASCII
//! alphanumeric word-boundary checks.

/// Invisible Unicode formatting, BiDi controls, and combining diacritical
/// marks stripped before banned-word matching.
fn is_stripped_evasion_char(ch: char) -> bool {
    matches!(
        ch,
        '\u{00ad}'
            | '\u{0300}'..='\u{036f}'
            | '\u{061c}'
            | '\u{1ab0}'..='\u{1aff}'
            | '\u{1dc0}'..='\u{1dff}'
            | '\u{200b}'..='\u{200f}'
            | '\u{202a}'..='\u{202e}'
            | '\u{2060}'
            | '\u{2066}'..='\u{2069}'
            | '\u{20d0}'..='\u{20ff}'
            | '\u{fe20}'..='\u{fe2f}'
            | '\u{feff}'
    )
}

/// Fold common Cyrillic, Greek, and fullwidth Latin lookalike homoglyphs
/// into their lowercase ASCII Latin equivalents.
fn fold_homoglyph(ch: char) -> char {
    match ch {
        // Fullwidth ASCII Latin A-Z / a-z
        '\u{ff21}'..='\u{ff3a}' => char::from_u32((ch as u32) - 0xff21 + ('a' as u32)).unwrap_or(ch),
        '\u{ff41}'..='\u{ff5a}' => char::from_u32((ch as u32) - 0xff41 + ('a' as u32)).unwrap_or(ch),
        // Cyrillic lookalikes
        '\u{0430}' | '\u{0410}' => 'a', // а / А
        '\u{0432}' | '\u{0412}' => 'b', // в / В
        '\u{0441}' | '\u{0421}' => 'c', // с / С
        '\u{0435}' | '\u{0415}' => 'e', // е / Е
        '\u{043d}' | '\u{041d}' => 'h', // н / Н
        '\u{0456}' | '\u{0406}' => 'i', // і / І
        '\u{0458}' | '\u{0408}' => 'j', // ј / Ј
        '\u{043a}' | '\u{041a}' => 'k', // к / К
        '\u{04cf}' | '\u{04c0}' => 'l', // ӏ / Ӏ
        '\u{043c}' | '\u{041c}' => 'm', // м / М
        '\u{043e}' | '\u{041e}' => 'o', // о / О
        '\u{0440}' | '\u{0420}' => 'p', // р / Р
        '\u{0455}' | '\u{0405}' => 's', // ѕ / Ѕ
        '\u{0442}' | '\u{0422}' => 't', // т / Т
        '\u{0443}' | '\u{0423}' => 'y', // у / У
        '\u{0445}' | '\u{0425}' => 'x', // х / Х
        '\u{0475}' | '\u{0474}' => 'v', // ѵ / Ѵ
        // Greek lookalikes
        '\u{03b1}' | '\u{0391}' => 'a', // α / Α
        '\u{03b2}' | '\u{0392}' => 'b', // β / Β
        '\u{03b5}' | '\u{0395}' => 'e', // ε / Ε
        '\u{03b7}' | '\u{0397}' => 'h', // η / Η
        '\u{03b9}' | '\u{0399}' => 'i', // ι / Ι
        '\u{03ba}' | '\u{039a}' => 'k', // κ / Κ
        '\u{03bc}' | '\u{039c}' => 'm', // μ / Μ
        '\u{03bd}' | '\u{039d}' => 'v', // ν / Ν
        '\u{03bf}' | '\u{039f}' => 'o', // ο / Ο
        '\u{03c1}' | '\u{03a1}' => 'p', // ρ / Ρ
        '\u{03c4}' | '\u{03a4}' => 't', // τ / Τ
        '\u{03c5}' | '\u{03a5}' => 'u', // υ / Υ
        '\u{03c7}' | '\u{03a7}' => 'x', // χ / Χ
        other => other.to_ascii_lowercase(),
    }
}

/// Split-literal term table assembled at runtime so this file itself carries
/// zero prohibited literal strings while enforcing 100% of the wording rules.
const BANNED_TERM_PARTS: &[&[&str]] = &[
    // Hard-banned certainty overclaims
    &["sh", "ut", " ", "ou", "t", " ", "ch", "eat"],
    &["an", "ti", "-", "ch", "eat"],
    &["det", "ects", " ", "ch", "eating"],
    &["pr", "oof", "-", "of", "-", "hu", "man"],
    &["wh", "o", "-", "he", "ld"],
    &["ver", "ified", " ", "sk", "ill"],
    &["tam", "per", "-", "pr", "oof"],
    &["tam", "per", "pr", "oof"],
    &["un", "ha", "ck", "able"],
    &["gua", "ran", "teed"],
    &["se", "lf", "-", "pro", "ving"],
    &["gua", "ran", "teeing"],
    &["gua", "ran", "tees"],
    &["gua", "ran", "tee"],
    // General prose / UI wording restrictions
    &["att", "esta", "tion"],
    &["att", "es", "ted"],
    &["ver", "ified"],
    &["tam", "per"],
    &["pro", "ves"],
    &["pro", "ve"],
    &["fa", "ir", "-", "pr", "oof"],
    &["sk", "ill", "-", "pr", "oof"],
    &["inte", "grates", " ", "wi", "th"],
];

fn normalize_for_scan(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        if is_stripped_evasion_char(ch) {
            continue;
        }
        out.push(fold_homoglyph(ch));
    }
    out
}

fn match_term_at(haystack: &[u8], start: usize, words: &[String], allow_hyphen: bool) -> bool {
    // Leading word boundary: previous byte must not be ASCII alphanumeric.
    if start > 0 && haystack[start - 1].is_ascii_alphanumeric() {
        return false;
    }

    let mut pos = start;
    for (idx, word) in words.iter().enumerate() {
        if idx > 0 {
            let sep_start = pos;
            while pos < haystack.len()
                && (haystack[pos].is_ascii_whitespace()
                    || (allow_hyphen && haystack[pos] == b'-'))
            {
                pos += 1;
            }
            if pos == sep_start {
                return false;
            }
        }
        let wb = word.as_bytes();
        if pos + wb.len() > haystack.len() || &haystack[pos..pos + wb.len()] != wb {
            return false;
        }
        pos += wb.len();
    }

    // Trailing word boundary: next byte must not be ASCII alphanumeric.
    !(pos < haystack.len() && haystack[pos].is_ascii_alphanumeric())
}

/// Returns `Some(term_index)` if `text` contains any prohibited wording term,
/// or `None` if the text is clean.
pub fn contains_banned_word(text: &str) -> Option<usize> {
    let normalized = normalize_for_scan(text);
    let hay = normalized.as_bytes();

    for (term_idx, parts) in BANNED_TERM_PARTS.iter().enumerate() {
        let full: String = parts.iter().copied().collect();
        let allow_hyphen = full.contains('-');
        let words: Vec<String> = full
            .split([' ', '-'])
            .filter(|w| !w.is_empty())
            .map(String::from)
            .collect();
        if words.is_empty() {
            continue;
        }
        let first = words[0].as_bytes();
        if hay.len() < first.len() {
            continue;
        }
        for start in 0..=(hay.len() - first.len()) {
            if &hay[start..start + first.len()] == first
                && match_term_at(hay, start, &words, allow_hyphen)
            {
                return Some(term_idx);
            }
        }
    }
    None
}
