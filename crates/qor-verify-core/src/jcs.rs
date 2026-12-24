use alloc::collections::BTreeSet;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use sha2::{Digest, Sha256};

use crate::error::VerifyError;

const SAFE_INT_MAX: i64 = 9_007_199_254_740_991;
const MAX_DEPTH: usize = 32;
const MAX_STRING_BYTES: usize = 65_536;
const MAX_INT_DIGITS: usize = 16;
/// Maximum members accepted in one JSON object (T-0295). Every object in
/// the committed conformance/corpus vectors stays far below this cap
/// (largest observed: 35 members), while the cap bounds per-object
/// bookkeeping independently of input size.
pub const MAX_OBJECT_MEMBERS: usize = 1024;

#[derive(Clone, Debug, PartialEq)]
pub enum Value {
    Null,
    Bool(bool),
    Int(i64),
    String(String),
    Array(Vec<Value>),
    Object(Vec<(String, Value)>),
}

impl Value {
    pub fn get<'a>(&'a self, key: &str) -> Option<&'a Value> {
        match self {
            Self::Object(rows) => rows.iter().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }
    pub fn as_str(&self) -> Option<&str> {
        match self { Self::String(s) => Some(s), _ => None }
    }
    pub fn as_int(&self) -> Option<i64> {
        match self { Self::Int(i) => Some(*i), _ => None }
    }
    pub fn as_array(&self) -> Option<&[Value]> {
        match self { Self::Array(a) => Some(a), _ => None }
    }
}

fn utf16_key_cmp(a: &str, b: &str) -> core::cmp::Ordering {
    a.encode_utf16().cmp(b.encode_utf16())
}

fn escape_string(s: &str, out: &mut String) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{8}' => out.push_str("\\b"),
            '\u{c}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                const HEX: &[u8; 16] = b"0123456789abcdef";
                let n = c as usize;
                out.push_str("\\u00");
                out.push(HEX[(n >> 4) & 15] as char);
                out.push(HEX[n & 15] as char);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

fn write_canonical(value: &Value, out: &mut String) {
    match value {
        Value::Null => out.push_str("null"),
        Value::Bool(true) => out.push_str("true"),
        Value::Bool(false) => out.push_str("false"),
        Value::Int(i) => out.push_str(&i.to_string()),
        Value::String(s) => escape_string(s, out),
        Value::Array(rows) => {
            out.push('[');
            for (i, row) in rows.iter().enumerate() {
                if i != 0 { out.push(','); }
                write_canonical(row, out);
            }
            out.push(']');
        }
        Value::Object(rows) => {
            let mut sorted: Vec<(&String, &Value)> = rows.iter().map(|(k, v)| (k, v)).collect();
            sorted.sort_by(|a, b| utf16_key_cmp(a.0, b.0));
            out.push('{');
            for (i, (key, row)) in sorted.iter().enumerate() {
                if i != 0 { out.push(','); }
                escape_string(key, out);
                out.push(':');
                write_canonical(row, out);
            }
            out.push('}');
        }
    }
}

pub fn canonicalize(value: &Value) -> Vec<u8> {
    let mut out = String::new();
    write_canonical(value, &mut out);
    out.into_bytes()
}

pub fn sha256_hex(data: &[u8]) -> String {
    let digest = Sha256::digest(data);
    let mut out = String::with_capacity(64);
    const HEX: &[u8; 16] = b"0123456789abcdef";
    for b in digest {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 15) as usize] as char);
    }
    out
}

pub fn validate_key_id(key_id: &str) -> Result<(), VerifyError> {
    let hex = key_id.strip_prefix("ed25519:").ok_or(VerifyError::BadKeyId)?;
    if hex.len() == 64 && hex.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) {
        Ok(())
    } else {
        Err(VerifyError::BadKeyId)
    }
}

fn lowercase_hex_digit(b: u8) -> Option<u32> {
    match b {
        b'0'..=b'9' => Some((b - b'0') as u32),
        b'a'..=b'f' => Some((b - b'a' + 10) as u32),
        _ => None,
    }
}

pub fn decode_hex(s: &str, out_len: usize) -> Option<Vec<u8>> {
    if s.len() != out_len * 2 || !s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) { return None; }
    let mut out = Vec::with_capacity(out_len);
    let bytes = s.as_bytes();
    for pair in bytes.as_chunks::<2>().0 {
        let hi = lowercase_hex_digit(pair[0])?;
        let lo = lowercase_hex_digit(pair[1])?;
        out.push(((hi << 4) | lo) as u8);
    }
    Some(out)
}

struct Parser<'a> {
    raw: &'a [u8],
    pos: usize,
}

impl<'a> Parser<'a> {
    fn skip_ws(&mut self) -> Result<(), VerifyError> {
        while self.pos < self.raw.len() {
            match self.raw[self.pos] {
                b'\r' => return Err(VerifyError::CrForbidden),
                b' ' | b'\t' | b'\n' => self.pos += 1,
                _ => break,
            }
        }
        Ok(())
    }

    fn parse(&mut self) -> Result<Value, VerifyError> {
        if self.raw.starts_with(b"\xef\xbb\xbf") { return Err(VerifyError::BomForbidden); }
        if self.raw.contains(&b'\r') { return Err(VerifyError::CrForbidden); }
        if core::str::from_utf8(self.raw).is_err() { return Err(VerifyError::JsonParseError); }
        self.skip_ws()?;
        if self.pos == self.raw.len() { return Err(VerifyError::JsonParseError); }
        let value = self.value(0)?;
        self.skip_ws()?;
        if self.pos != self.raw.len() { return Err(VerifyError::JsonParseError); }
        Ok(value)
    }

    fn value(&mut self, depth: usize) -> Result<Value, VerifyError> {
        self.skip_ws()?;
        let Some(&b) = self.raw.get(self.pos) else { return Err(VerifyError::JsonParseError); };
        match b {
            b'{' => self.object(depth + 1),
            b'[' => self.array(depth + 1),
            b'"' => self.string().map(Value::String),
            b't' => self.literal(b"true", Value::Bool(true)),
            b'f' => self.literal(b"false", Value::Bool(false)),
            b'n' => self.literal(b"null", Value::Null),
            b'N' | b'I' => {
                if self.raw[self.pos..].starts_with(b"NaN") || self.raw[self.pos..].starts_with(b"Infinity") {
                    Err(VerifyError::NanOrInfinityForbidden)
                } else { Err(VerifyError::JsonParseError) }
            }
            b'-' | b'0'..=b'9' => self.number(),
            _ => Err(VerifyError::JsonParseError),
        }
    }

    fn literal(&mut self, text: &[u8], value: Value) -> Result<Value, VerifyError> {
        if self.raw[self.pos..].starts_with(text) {
            self.pos += text.len();
            Ok(value)
        } else { Err(VerifyError::JsonParseError) }
    }

    fn object(&mut self, depth: usize) -> Result<Value, VerifyError> {
        if depth > MAX_DEPTH { return Err(VerifyError::JsonParseError); }
        self.pos += 1;
        let mut rows = Vec::new();
        // Seen decoded keys (T-0295): O(log K) duplicate detection per
        // member instead of the former linear scan over `rows`, so a
        // K-member object costs O(K log K) rather than O(K^2).
        let mut seen: BTreeSet<String> = BTreeSet::new();
        self.skip_ws()?;
        if self.raw.get(self.pos) == Some(&b'}') { self.pos += 1; return Ok(Value::Object(rows)); }
        loop {
            self.skip_ws()?;
            if self.raw.get(self.pos) != Some(&b'"') { return Err(VerifyError::JsonParseError); }
            let key = self.string()?;
            // Duplicate detection precedes the member cap so a repeated
            // key keeps reporting `DuplicateKey` exactly as before.
            if !seen.insert(key.clone()) { return Err(VerifyError::DuplicateKey); }
            if rows.len() >= MAX_OBJECT_MEMBERS { return Err(VerifyError::ObjectMemberOverflow); }
            self.skip_ws()?;
            if self.raw.get(self.pos) != Some(&b':') { return Err(VerifyError::JsonParseError); }
            self.pos += 1;
            let value = self.value(depth)?;
            rows.push((key, value));
            self.skip_ws()?;
            match self.raw.get(self.pos) {
                Some(b',') => self.pos += 1,
                Some(b'}') => { self.pos += 1; return Ok(Value::Object(rows)); }
                _ => return Err(VerifyError::JsonParseError),
            }
        }
    }

    fn array(&mut self, depth: usize) -> Result<Value, VerifyError> {
        if depth > MAX_DEPTH { return Err(VerifyError::JsonParseError); }
        self.pos += 1;
        let mut rows = Vec::new();
        self.skip_ws()?;
        if self.raw.get(self.pos) == Some(&b']') { self.pos += 1; return Ok(Value::Array(rows)); }
        loop {
            rows.push(self.value(depth)?);
            self.skip_ws()?;
            match self.raw.get(self.pos) {
                Some(b',') => self.pos += 1,
                Some(b']') => { self.pos += 1; return Ok(Value::Array(rows)); }
                _ => return Err(VerifyError::JsonParseError),
            }
        }
    }

    fn hex4(&mut self) -> Result<u16, VerifyError> {
        if self.pos + 4 > self.raw.len() { return Err(VerifyError::JsonParseError); }
        let mut n = 0u16;
        for _ in 0..4 {
            let d = (self.raw[self.pos] as char).to_digit(16).ok_or(VerifyError::JsonParseError)? as u16;
            n = (n << 4) | d;
            self.pos += 1;
        }
        Ok(n)
    }

    fn string(&mut self) -> Result<String, VerifyError> {
        if self.raw.get(self.pos) != Some(&b'"') { return Err(VerifyError::JsonParseError); }
        self.pos += 1;
        let mut out = String::new();
        loop {
            let Some(&b) = self.raw.get(self.pos) else { return Err(VerifyError::JsonParseError); };
            self.pos += 1;
            let ch = match b {
                b'"' => break,
                b'\\' => {
                    let Some(&esc) = self.raw.get(self.pos) else { return Err(VerifyError::JsonParseError); };
                    self.pos += 1;
                    match esc {
                        b'"' => '"',
                        b'\\' => '\\',
                        b'/' => '/',
                        b'b' => '\u{8}',
                        b'f' => '\u{c}',
                        b'n' => '\n',
                        b'r' => '\r',
                        b't' => '\t',
                        b'u' => {
                            let first = self.hex4()?;
                            if (0xd800..=0xdbff).contains(&first) {
                                if self.pos + 2 > self.raw.len() || &self.raw[self.pos..self.pos + 2] != b"\\u" {
                                    return Err(VerifyError::JsonParseError);
                                }
                                self.pos += 2;
                                let second = self.hex4()?;
                                if !(0xdc00..=0xdfff).contains(&second) { return Err(VerifyError::JsonParseError); }
                                let scalar = 0x10000u32 + (((first as u32) - 0xd800) << 10) + ((second as u32) - 0xdc00);
                                char::from_u32(scalar).ok_or(VerifyError::JsonParseError)?
                            } else if (0xdc00..=0xdfff).contains(&first) {
                                return Err(VerifyError::JsonParseError);
                            } else {
                                char::from_u32(first as u32).ok_or(VerifyError::JsonParseError)?
                            }
                        }
                        _ => return Err(VerifyError::JsonParseError),
                    }
                }
                0x00..=0x1f => return Err(VerifyError::JsonParseError),
                0x20..=0x7f => {
                    let start = self.pos - 1;
                    while let Some(&next) = self.raw.get(self.pos) {
                        if !(0x20..0x80).contains(&next) || next == b'"' || next == b'\\' {
                            break;
                        }
                        self.pos += 1;
                    }
                    let chunk = &self.raw[start..self.pos];
                    if out.len() + chunk.len() > MAX_STRING_BYTES {
                        return Err(VerifyError::JsonParseError);
                    }
                    let text = core::str::from_utf8(chunk).map_err(|_| VerifyError::JsonParseError)?;
                    out.push_str(text);
                    continue;
                }
                _ => {
                    let start = self.pos - 1;
                    let width = utf8_width(b);
                    if width == 0 || start + width > self.raw.len() { return Err(VerifyError::JsonParseError); }
                    let text = core::str::from_utf8(&self.raw[start..start + width]).map_err(|_| VerifyError::JsonParseError)?;
                    let mut chars = text.chars();
                    let Some(parsed) = chars.next() else { return Err(VerifyError::JsonParseError); };
                    self.pos = start + width;
                    parsed
                }
            };
            let next_len = out.len() + ch.len_utf8();
            if next_len > MAX_STRING_BYTES { return Err(VerifyError::JsonParseError); }
            out.push(ch);
        }
        Ok(out)
    }

    fn number(&mut self) -> Result<Value, VerifyError> {
        let start = self.pos;
        if self.raw.get(self.pos) == Some(&b'-') {
            self.pos += 1;
            if self.raw[self.pos..].starts_with(b"Infinity") { return Err(VerifyError::NanOrInfinityForbidden); }
        }
        let digit_start = self.pos;
        match self.raw.get(self.pos) {
            Some(b'0') => {
                self.pos += 1;
                if matches!(self.raw.get(self.pos), Some(b'0'..=b'9')) { return Err(VerifyError::JsonParseError); }
            }
            Some(b'1'..=b'9') => while matches!(self.raw.get(self.pos), Some(b'0'..=b'9')) { self.pos += 1; },
            _ => return Err(VerifyError::JsonParseError),
        }
        if matches!(self.raw.get(self.pos), Some(b'.') | Some(b'e') | Some(b'E')) { return Err(VerifyError::FloatForbidden); }
        let digits = self.pos - digit_start;
        if digits > MAX_INT_DIGITS { return Err(VerifyError::IntOutOfRange); }
        let text = core::str::from_utf8(&self.raw[start..self.pos]).map_err(|_| VerifyError::JsonParseError)?;
        if text == "-0" { return Err(VerifyError::NegativeZeroForbidden); }
        let n: i64 = text.parse().map_err(|_| VerifyError::IntOutOfRange)?;
        if !(-SAFE_INT_MAX..=SAFE_INT_MAX).contains(&n) { return Err(VerifyError::IntOutOfRange); }
        Ok(Value::Int(n))
    }
}

fn utf8_width(first: u8) -> usize {
    match first {
        0x00..=0x7f => 1,
        0xc2..=0xdf => 2,
        0xe0..=0xef => 3,
        0xf0..=0xf4 => 4,
        _ => 0,
    }
}

pub fn parse_strict(raw: &[u8]) -> Result<Value, VerifyError> {
    Parser { raw, pos: 0 }.parse()
}

pub fn parse_canonical(raw: &[u8]) -> Result<Value, VerifyError> {
    let value = parse_strict(raw)?;
    if canonicalize(&value) != raw { return Err(VerifyError::NonCanonicalBytes); }
    Ok(value)
}
