//! Qor-JCS-v2: hardened RFC 8785 subset for QorHub v2 payloads and envelopes.
//!
//! Zero-heap slice/streaming primitives usable under `--no-default-features`
//! (zero `alloc` import): a strict canonical-order validator
//! (`validate_v2`), a bounded canonical emitter (`canonicalize_v2_into`),
//! a strict UTF-16 key comparator (`utf16_key_cmp`), a top-level field
//! scanner distinguishing absent keys from explicit `null`
//! (`find_field_v2`), and a base-10 `u64` string helper (`u64_to_ascii`).
//!
//! Strictness contract (canonical input form):
//! - Object keys MUST appear sorted by unsigned 16-bit UTF-16 code units
//!   (astral U+10000+ keys sort before BMP U+E000..U+FFFF; `U+1F600` <
//!   `U+FF5E`), duplicate keys rejected.
//! - IEEE 754 floats (any `.`/`e`/`E`), `-0`, NaN/Infinity, and integers
//!   outside ±(2^53 - 1) are rejected; 64-bit quantities travel as base-10
//!   ASCII strings (`u64_to_ascii`).
//! - No UTF-8 BOM, no raw CR (0x0D), no unescaped U+0000..U+001F, no lone
//!   UTF-16 surrogates, no whitespace between tokens, no trailing
//!   whitespace.

use core::cmp::Ordering;

use crate::error::VerifyError;

const SAFE_INT_MAX: i64 = 9_007_199_254_740_991;
const MAX_DEPTH: usize = 32;
const MAX_STRING_BYTES: usize = 65_536;
const MAX_INT_DIGITS: usize = 16;

/// Maximum object members captured per nesting level by
/// `canonicalize_v2_into` (fixed-size stack table; `validate_v2` is
/// unbounded because canonical-order input is checked pairwise).
pub const MAX_MEMBERS: usize = 128;

/// Result of `find_field_v2`: absent keys are strictly distinguished from
/// explicit `null` values.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FieldStatus<'a> {
    Absent,
    Null,
    Present(&'a [u8]),
}

/// Strict UTF-16 code-unit ordering for canonical key sort.
pub fn utf16_key_cmp(a: &str, b: &str) -> Ordering {
    a.encode_utf16().cmp(b.encode_utf16())
}

/// Base-10 ASCII encode of a `u64` into `out`; returns bytes written.
/// Used to encode 64-bit timestamps/counters/amounts as JSON strings.
pub fn u64_to_ascii(v: u64, out: &mut [u8]) -> Result<usize, VerifyError> {
    let mut tmp = [0u8; 20];
    let mut i = tmp.len();
    let mut n = v;
    loop {
        i -= 1;
        tmp[i] = b'0' + (n % 10) as u8;
        n /= 10;
        if n == 0 { break; }
    }
    let len = tmp.len() - i;
    if out.len() < len { return Err(VerifyError::BufferTooSmall); }
    out[..len].copy_from_slice(&tmp[i..]);
    Ok(len)
}

/// Validate that `raw` is canonical Qor-JCS-v2 JSON (sorted keys, no
/// whitespace, all strictness rules above).
pub fn validate_v2(raw: &[u8]) -> Result<(), VerifyError> {
    let mut sc = Scanner::new(raw);
    sc.preamble()?;
    sc.ws()?;
    if sc.at_eof() { return Err(VerifyError::JsonParseError); }
    sc.scan_value(0)?;
    sc.ws()?;
    if !sc.at_eof() { return Err(VerifyError::JsonParseError); }
    Ok(())
}

/// Normalize strict-JSON `raw` (loose whitespace and arbitrary key order
/// allowed) into canonical Qor-JCS-v2 bytes written to `out`; returns the
/// canonical byte length. The canonical form never exceeds `raw.len()`, so
/// a caller buffer of `raw.len()` always suffices. Objects with more than
/// `MAX_MEMBERS` members fail closed with `ObjectMemberOverflow`.
pub fn canonicalize_v2_into(raw: &[u8], out_buf: &mut [u8]) -> Result<usize, VerifyError> {
    let mut sc = Scanner::loose(raw);
    sc.preamble()?;
    let mut out = Out { buf: out_buf, n: 0 };
    emit_value(&mut sc, &mut out, 0)?;
    sc.ws()?;
    if !sc.at_eof() { return Err(VerifyError::JsonParseError); }
    Ok(out.n)
}

/// Top-level object member lookup on validated canonical input.
pub fn find_field_v2<'a>(raw: &'a [u8], field: &str) -> Result<FieldStatus<'a>, VerifyError> {
    validate_v2(raw)?;
    let mut sc = Scanner::new(raw);
    sc.ws()?;
    if sc.peek() != Some(b'{') { return Err(VerifyError::JsonParseError); }
    if sc.object_open()? {
        loop {
            let m = sc.member(0)?;
            let key = &raw[m.key_start..m.key_end];
            if key_eq_str(key, field)? {
                return Ok(if raw[m.val_start] == b'n' {
                    FieldStatus::Null
                } else {
                    FieldStatus::Present(&raw[m.val_start..m.val_end])
                });
            }
            if sc.object_end()? { break; }
        }
    }
    Ok(FieldStatus::Absent)
}

#[derive(Clone, Copy)]
pub(crate) struct Member {
    pub(crate) key_start: usize,
    pub(crate) key_end: usize,
    pub(crate) val_start: usize,
    pub(crate) val_end: usize,
}

const EMPTY_MEMBER: Member = Member { key_start: 0, key_end: 0, val_start: 0, val_end: 0 };

struct MemberTable {
    rows: [Member; MAX_MEMBERS],
    len: usize,
}

impl MemberTable {
    fn new() -> Self { Self { rows: [EMPTY_MEMBER; MAX_MEMBERS], len: 0 } }

    fn push(&mut self, m: Member) -> Result<(), VerifyError> {
        if self.len == MAX_MEMBERS { return Err(VerifyError::ObjectMemberOverflow); }
        self.rows[self.len] = m;
        self.len += 1;
        Ok(())
    }

    fn sort_by_key(&mut self, raw: &[u8]) -> Result<(), VerifyError> {
        for i in 1..self.len {
            let mut j = i;
            while j > 0 {
                let a = &raw[self.rows[j - 1].key_start..self.rows[j - 1].key_end];
                let b = &raw[self.rows[j].key_start..self.rows[j].key_end];
                if key_cmp_raw(a, b)? == Ordering::Greater {
                    self.rows.swap(j - 1, j);
                    j -= 1;
                } else {
                    break;
                }
            }
        }
        for w in self.rows[..self.len].windows(2) {
            let a = &raw[w[0].key_start..w[0].key_end];
            let b = &raw[w[1].key_start..w[1].key_end];
            if key_cmp_raw(a, b)? == Ordering::Equal { return Err(VerifyError::DuplicateKey); }
        }
        Ok(())
    }
}

/// Decodes a JSON string body (raw bytes between the quotes) into UTF-16
/// code units, honoring escapes and surrogate pairs. Input is already
/// validated by `Scanner::scan_string_body`, so `Err` is unreachable for
/// pre-validated slices.
struct KeyUnits<'a> {
    body: &'a [u8],
    pos: usize,
    pending: Option<u16>,
}

impl<'a> KeyUnits<'a> {
    fn next_unit(&mut self) -> Result<Option<u16>, VerifyError> {
        if let Some(u) = self.pending.take() { return Ok(Some(u)); }
        let Some(&b) = self.body.get(self.pos) else { return Ok(None); };
        if b == b'\\' {
            let esc = *self.body.get(self.pos + 1).ok_or(VerifyError::JsonParseError)?;
            self.pos += 2;
            let unit = match esc {
                b'"' => 0x22,
                b'\\' => 0x5c,
                b'/' => 0x2f,
                b'b' => 0x08,
                b'f' => 0x0c,
                b'n' => 0x0a,
                b'r' => 0x0d,
                b't' => 0x09,
                b'u' => self.hex4()?,
                _ => return Err(VerifyError::JsonParseError),
            };
            Ok(Some(unit))
        } else {
            let w = utf8_len(b);
            if w == 0 || self.pos + w > self.body.len() { return Err(VerifyError::JsonParseError); }
            let s = core::str::from_utf8(&self.body[self.pos..self.pos + w])
                .map_err(|_| VerifyError::JsonParseError)?;
            let ch = s.chars().next().ok_or(VerifyError::JsonParseError)?;
            self.pos += w;
            let mut buf = [0u16; 2];
            let enc = ch.encode_utf16(&mut buf);
            if enc.len() == 2 { self.pending = Some(enc[1]); }
            Ok(Some(enc[0]))
        }
    }

    fn hex4(&mut self) -> Result<u16, VerifyError> {
        if self.pos + 4 > self.body.len() { return Err(VerifyError::JsonParseError); }
        let mut n = 0u16;
        for _ in 0..4 {
            let d = (self.body[self.pos] as char)
                .to_digit(16)
                .ok_or(VerifyError::JsonParseError)? as u16;
            n = (n << 4) | d;
            self.pos += 1;
        }
        Ok(n)
    }
}

/// UTF-16 code-unit comparison over raw JSON string bodies (decoded).
pub(crate) fn key_cmp_raw(a: &[u8], b: &[u8]) -> Result<Ordering, VerifyError> {
    let mut ia = KeyUnits { body: a, pos: 0, pending: None };
    let mut ib = KeyUnits { body: b, pos: 0, pending: None };
    loop {
        match (ia.next_unit()?, ib.next_unit()?) {
            (None, None) => return Ok(Ordering::Equal),
            (None, Some(_)) => return Ok(Ordering::Less),
            (Some(_), None) => return Ok(Ordering::Greater),
            (Some(x), Some(y)) if x != y => return Ok(x.cmp(&y)),
            _ => {}
        }
    }
}

pub(crate) fn key_eq_str(body: &[u8], s: &str) -> Result<bool, VerifyError> {
    let mut it = KeyUnits { body, pos: 0, pending: None };
    for u in s.encode_utf16() {
        match it.next_unit()? {
            Some(x) if x == u => {}
            _ => return Ok(false),
        }
    }
    Ok(it.next_unit()?.is_none())
}

fn utf8_len(first: u8) -> usize {
    match first {
        0x00..=0x7f => 1,
        0xc2..=0xdf => 2,
        0xe0..=0xef => 3,
        0xf0..=0xf4 => 4,
        _ => 0,
    }
}

/// Cursor over a raw JSON byte slice. `strict` mode (canonical input)
/// rejects any whitespace byte between tokens; `loose` mode skips them.
/// Raw CR is rejected by `preamble` in both modes.
pub(crate) struct Scanner<'a> {
    pub(crate) raw: &'a [u8],
    pub(crate) pos: usize,
    strict: bool,
}

impl<'a> Scanner<'a> {
    pub(crate) fn new(raw: &'a [u8]) -> Self { Self { raw, pos: 0, strict: true } }
    pub(crate) fn loose(raw: &'a [u8]) -> Self { Self { raw, pos: 0, strict: false } }
    pub(crate) fn at_eof(&self) -> bool { self.pos == self.raw.len() }
    fn peek(&self) -> Option<u8> { self.raw.get(self.pos).copied() }
    fn bump(&mut self) { self.pos += 1; }

    /// Byte-level access for sibling modules driving the scanner over
    /// validated regions (e.g., `dsse_v2` signature arrays).
    pub(crate) fn peek_byte(&self) -> Option<u8> { self.peek() }
    pub(crate) fn bump_byte(&mut self) { self.bump() }
    pub(crate) fn bump_open_array(&mut self) {
        if self.peek() == Some(b'[') { self.bump(); }
    }

    fn preamble(&mut self) -> Result<(), VerifyError> {
        if self.raw.starts_with(b"\xef\xbb\xbf") { return Err(VerifyError::BomForbidden); }
        if self.raw.contains(&b'\r') { return Err(VerifyError::CrForbidden); }
        if core::str::from_utf8(self.raw).is_err() { return Err(VerifyError::JsonParseError); }
        Ok(())
    }

    pub(crate) fn ws(&mut self) -> Result<(), VerifyError> {
        if self.strict {
            match self.peek() {
                Some(b' ' | b'\t' | b'\n') => Err(VerifyError::NonCanonicalBytes),
                _ => Ok(()),
            }
        } else {
            while matches!(self.peek(), Some(b' ' | b'\t' | b'\n')) { self.bump(); }
            Ok(())
        }
    }

    fn expect(&mut self, b: u8) -> Result<(), VerifyError> {
        if self.peek() == Some(b) { self.bump(); Ok(()) } else { Err(VerifyError::JsonParseError) }
    }

    fn literal(&mut self, text: &[u8]) -> Result<(), VerifyError> {
        if self.raw[self.pos..].starts_with(text) {
            self.pos += text.len();
            Ok(())
        } else {
            Err(VerifyError::JsonParseError)
        }
    }

    /// Consume `{`; returns false if the object was empty (`}` consumed).
    pub(crate) fn object_open(&mut self) -> Result<bool, VerifyError> {
        self.ws()?;
        self.expect(b'{')?;
        self.ws()?;
        if self.peek() == Some(b'}') { self.bump(); return Ok(false); }
        Ok(true)
    }

    /// Read one `key : value` member; value is fully validated. Call after
    /// `object_open` and follow with `object_end`.
    pub(crate) fn member(&mut self, depth: usize) -> Result<Member, VerifyError> {
        self.ws()?;
        let (key_start, key_end) = self.scan_string_body()?;
        self.ws()?;
        self.expect(b':')?;
        self.ws()?;
        let val_start = self.pos;
        self.scan_value(depth)?;
        let val_end = self.pos;
        Ok(Member { key_start, key_end, val_start, val_end })
    }

    /// After a member: `,` -> Ok(false) to continue, `}` -> Ok(true) to close.
    pub(crate) fn object_end(&mut self) -> Result<bool, VerifyError> {
        self.ws()?;
        match self.peek() {
            Some(b',') => { self.bump(); Ok(false) }
            Some(b'}') => { self.bump(); Ok(true) }
            _ => Err(VerifyError::JsonParseError),
        }
    }

    /// Validate a string literal at the cursor; returns the decoded-source
    /// body range (raw bytes between the quotes). Cursor ends past `"`.
    pub(crate) fn scan_string_body(&mut self) -> Result<(usize, usize), VerifyError> {
        self.expect(b'"')?;
        let start = self.pos;
        loop {
            let Some(b) = self.peek() else { return Err(VerifyError::JsonParseError); };
            match b {
                b'"' => {
                    let end = self.pos;
                    self.bump();
                    return Ok((start, end));
                }
                b'\\' => {
                    self.bump();
                    self.scan_escape()?;
                }
                0x00..=0x1f => return Err(VerifyError::JsonParseError),
                _ => {
                    let w = utf8_len(b);
                    if w == 0 || self.pos + w > self.raw.len() {
                        return Err(VerifyError::JsonParseError);
                    }
                    self.pos += w;
                }
            }
            if self.pos - start > MAX_STRING_BYTES { return Err(VerifyError::JsonParseError); }
        }
    }

    fn scan_escape(&mut self) -> Result<(), VerifyError> {
        match self.peek() {
            Some(b'"' | b'\\' | b'/' | b'b' | b'f' | b'n' | b'r' | b't') => {
                self.bump();
                Ok(())
            }
            Some(b'u') => {
                self.bump();
                let first = self.hex4()?;
                if (0xd800..=0xdbff).contains(&first) {
                    if self.peek() != Some(b'\\') || self.raw.get(self.pos + 1) != Some(&b'u') {
                        return Err(VerifyError::JsonParseError);
                    }
                    self.pos += 2;
                    let second = self.hex4()?;
                    if !(0xdc00..=0xdfff).contains(&second) {
                        return Err(VerifyError::JsonParseError);
                    }
                } else if (0xdc00..=0xdfff).contains(&first) {
                    return Err(VerifyError::JsonParseError);
                }
                Ok(())
            }
            _ => Err(VerifyError::JsonParseError),
        }
    }

    fn hex4(&mut self) -> Result<u16, VerifyError> {
        if self.pos + 4 > self.raw.len() { return Err(VerifyError::JsonParseError); }
        let mut n = 0u16;
        for _ in 0..4 {
            let d = (self.raw[self.pos] as char)
                .to_digit(16)
                .ok_or(VerifyError::JsonParseError)? as u16;
            n = (n << 4) | d;
            self.pos += 1;
        }
        Ok(n)
    }

    fn scan_number(&mut self) -> Result<(), VerifyError> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.bump();
            if self.raw[self.pos..].starts_with(b"Infinity") {
                return Err(VerifyError::NanOrInfinityForbidden);
            }
        }
        let digit_start = self.pos;
        match self.peek() {
            Some(b'0') => {
                self.bump();
                if matches!(self.peek(), Some(b'0'..=b'9')) {
                    return Err(VerifyError::JsonParseError);
                }
            }
            Some(b'1'..=b'9') => {
                while matches!(self.peek(), Some(b'0'..=b'9')) { self.bump(); }
            }
            _ => return Err(VerifyError::JsonParseError),
        }
        if matches!(self.peek(), Some(b'.') | Some(b'e') | Some(b'E')) {
            return Err(VerifyError::FloatForbidden);
        }
        if self.pos - digit_start > MAX_INT_DIGITS {
            return Err(VerifyError::IntOutOfRange);
        }
        let text = core::str::from_utf8(&self.raw[start..self.pos])
            .map_err(|_| VerifyError::JsonParseError)?;
        if text == "-0" { return Err(VerifyError::NegativeZeroForbidden); }
        let n: i64 = text.parse().map_err(|_| VerifyError::IntOutOfRange)?;
        if !(-SAFE_INT_MAX..=SAFE_INT_MAX).contains(&n) {
            return Err(VerifyError::IntOutOfRange);
        }
        Ok(())
    }

    fn scan_value(&mut self, depth: usize) -> Result<(), VerifyError> {
        self.ws()?;
        match self.peek() {
            Some(b'{') => self.scan_object(depth + 1),
            Some(b'[') => self.scan_array(depth + 1),
            Some(b'"') => self.scan_string_body().map(|_| ()),
            Some(b't') => self.literal(b"true"),
            Some(b'f') => self.literal(b"false"),
            Some(b'n') => self.literal(b"null"),
            Some(b'N' | b'I') => {
                if self.raw[self.pos..].starts_with(b"NaN")
                    || self.raw[self.pos..].starts_with(b"Infinity")
                {
                    Err(VerifyError::NanOrInfinityForbidden)
                } else {
                    Err(VerifyError::JsonParseError)
                }
            }
            Some(b'-' | b'0'..=b'9') => self.scan_number(),
            _ => Err(VerifyError::JsonParseError),
        }
    }

    fn scan_object(&mut self, depth: usize) -> Result<(), VerifyError> {
        if depth > MAX_DEPTH { return Err(VerifyError::JsonParseError); }
        if self.object_open()? {
            let mut prev: Option<(usize, usize)> = None;
            loop {
                let m = self.member(depth)?;
                if self.strict {
                    if let Some((ps, pe)) = prev {
                        match key_cmp_raw(&self.raw[ps..pe], &self.raw[m.key_start..m.key_end])? {
                            Ordering::Equal => return Err(VerifyError::DuplicateKey),
                            Ordering::Greater => return Err(VerifyError::KeyOrderInvalid),
                            Ordering::Less => {}
                        }
                    }
                    prev = Some((m.key_start, m.key_end));
                }
                if self.object_end()? { break; }
            }
        }
        Ok(())
    }

    fn scan_array(&mut self, depth: usize) -> Result<(), VerifyError> {
        if depth > MAX_DEPTH { return Err(VerifyError::JsonParseError); }
        self.bump();
        self.ws()?;
        if self.peek() == Some(b']') { self.bump(); return Ok(()); }
        loop {
            self.scan_value(depth)?;
            self.ws()?;
            match self.peek() {
                Some(b',') => self.bump(),
                Some(b']') => {
                    self.bump();
                    return Ok(());
                }
                _ => return Err(VerifyError::JsonParseError),
            }
        }
    }
}

struct Out<'a> {
    buf: &'a mut [u8],
    n: usize,
}

impl Out<'_> {
    fn put(&mut self, bytes: &[u8]) -> Result<(), VerifyError> {
        if self.n + bytes.len() > self.buf.len() { return Err(VerifyError::BufferTooSmall); }
        self.buf[self.n..self.n + bytes.len()].copy_from_slice(bytes);
        self.n += bytes.len();
        Ok(())
    }
    fn put_u8(&mut self, b: u8) -> Result<(), VerifyError> { self.put(&[b]) }
    fn put_char(&mut self, c: char) -> Result<(), VerifyError> {
        let mut tmp = [0u8; 4];
        self.put(c.encode_utf8(&mut tmp).as_bytes())
    }
}

fn emit_string_body(body: &[u8], out: &mut Out<'_>) -> Result<(), VerifyError> {
    out.put_u8(b'"')?;
    let mut it = KeyUnits { body, pos: 0, pending: None };
    while let Some(u) = it.next_unit()? {
        match u {
            0x22 => out.put(b"\\\"")?,
            0x5c => out.put(b"\\\\")?,
            0x08 => out.put(b"\\b")?,
            0x09 => out.put(b"\\t")?,
            0x0a => out.put(b"\\n")?,
            0x0c => out.put(b"\\f")?,
            0x0d => out.put(b"\\r")?,
            0x00..=0x1f => {
                const HEX: &[u8; 16] = b"0123456789abcdef";
                out.put(b"\\u00")?;
                out.put_u8(HEX[(u >> 4) as usize])?;
                out.put_u8(HEX[(u & 15) as usize])?;
            }
            0xd800..=0xdbff => {
                let lo = it.next_unit()?.ok_or(VerifyError::JsonParseError)?;
                if !(0xdc00..=0xdfff).contains(&lo) {
                    return Err(VerifyError::JsonParseError);
                }
                let scalar = 0x10000u32 + (((u as u32) - 0xd800) << 10) + ((lo as u32) - 0xdc00);
                let ch = char::from_u32(scalar).ok_or(VerifyError::JsonParseError)?;
                out.put_char(ch)?;
            }
            0xdc00..=0xdfff => return Err(VerifyError::JsonParseError),
            _ => {
                let ch = char::from_u32(u as u32).ok_or(VerifyError::JsonParseError)?;
                out.put_char(ch)?;
            }
        }
    }
    out.put_u8(b'"')
}

fn emit_value(sc: &mut Scanner<'_>, out: &mut Out<'_>, depth: usize) -> Result<(), VerifyError> {
    sc.ws()?;
    match sc.peek() {
        Some(b'{') => {
            if depth + 1 > MAX_DEPTH { return Err(VerifyError::JsonParseError); }
            let mut table = MemberTable::new();
            if sc.object_open()? {
                loop {
                    let m = sc.member(depth)?;
                    table.push(m)?;
                    if sc.object_end()? { break; }
                }
            }
            table.sort_by_key(sc.raw)?;
            out.put_u8(b'{')?;
            for (i, m) in table.rows[..table.len].iter().enumerate() {
                if i != 0 { out.put_u8(b',')?; }
                emit_string_body(&sc.raw[m.key_start..m.key_end], out)?;
                out.put_u8(b':')?;
                let mut sub = Scanner::loose(sc.raw);
                sub.pos = m.val_start;
                emit_value(&mut sub, out, depth + 1)?;
            }
            out.put_u8(b'}')
        }
        Some(b'[') => {
            if depth + 1 > MAX_DEPTH { return Err(VerifyError::JsonParseError); }
            sc.bump();
            sc.ws()?;
            if sc.peek() == Some(b']') { sc.bump(); return out.put(b"[]"); }
            out.put_u8(b'[')?;
            let mut i = 0usize;
            loop {
                if i != 0 { out.put_u8(b',')?; }
                emit_value(sc, out, depth + 1)?;
                sc.ws()?;
                match sc.peek() {
                    Some(b',') => sc.bump(),
                    Some(b']') => {
                        sc.bump();
                        return out.put_u8(b']');
                    }
                    _ => return Err(VerifyError::JsonParseError),
                }
                i += 1;
            }
        }
        Some(b'"') => {
            let (s, e) = sc.scan_string_body()?;
            emit_string_body(&sc.raw[s..e], out)
        }
        Some(b't') => {
            sc.literal(b"true")?;
            out.put(b"true")
        }
        Some(b'f') => {
            sc.literal(b"false")?;
            out.put(b"false")
        }
        Some(b'n') => {
            sc.literal(b"null")?;
            out.put(b"null")
        }
        Some(b'N' | b'I') => Err(VerifyError::NanOrInfinityForbidden),
        Some(b'-' | b'0'..=b'9') => {
            let start = sc.pos;
            sc.scan_number()?;
            out.put(&sc.raw[start..sc.pos])
        }
        _ => Err(VerifyError::JsonParseError),
    }
}

/// Required 64-bit decimal-string counter fields on `qor.lounge.inbox.v1`
/// outbox payloads (Wave W1).
pub const OUTBOX_COUNTER_FIELDS: &[&str] = &["host_epoch", "epoch_hop_seq", "kel_seq"];

/// Parse a canonical base-10 `u64` JSON string token (`"<digits>"`).
/// Rejects bare numbers, leading zeros (`"01"`), signs, whitespace,
/// escapes, non-digit characters, and values above `u64::MAX`.
pub fn parse_u64_decimal_str(raw_json_value: &[u8]) -> Result<u64, VerifyError> {
    if raw_json_value.len() < 3
        || raw_json_value[0] != b'"'
        || raw_json_value[raw_json_value.len() - 1] != b'"'
    {
        return Err(VerifyError::SchemaError);
    }
    let body = &raw_json_value[1..raw_json_value.len() - 1];
    if body.len() > 20 || (body.len() > 1 && body[0] == b'0') {
        return Err(VerifyError::SchemaError);
    }
    let mut acc: u64 = 0;
    for &b in body {
        if !b.is_ascii_digit() {
            return Err(VerifyError::SchemaError);
        }
        let d = (b - b'0') as u64;
        acc = acc
            .checked_mul(10)
            .and_then(|v| v.checked_add(d))
            .ok_or(VerifyError::IntOutOfRange)?;
    }
    Ok(acc)
}

fn check_ascii_keys_value(sc: &mut Scanner<'_>, depth: usize) -> Result<(), VerifyError> {
    if depth >= MAX_DEPTH {
        return Err(VerifyError::JsonParseError);
    }
    match sc.peek() {
        Some(b'{') => {
            if sc.object_open()? {
                loop {
                    let (ks, ke) = sc.scan_string_body()?;
                    let key = &sc.raw[ks..ke];
                    if key.is_empty()
                        || key.iter().any(|&b| !(0x20..=0x7e).contains(&b) || b == b'\\')
                    {
                        return Err(VerifyError::SchemaError);
                    }
                    sc.expect(b':')?;
                    check_ascii_keys_value(sc, depth + 1)?;
                    if sc.object_end()? {
                        break;
                    }
                }
            }
            Ok(())
        }
        Some(b'[') => {
            sc.bump_open_array();
            if sc.peek() == Some(b']') {
                sc.bump_byte();
                return Ok(());
            }
            loop {
                check_ascii_keys_value(sc, depth + 1)?;
                match sc.peek() {
                    Some(b',') => sc.bump_byte(),
                    Some(b']') => {
                        sc.bump_byte();
                        break;
                    }
                    _ => return Err(VerifyError::JsonParseError),
                }
            }
            Ok(())
        }
        _ => sc.scan_value(depth),
    }
}

/// Strict superset of `validate_v2`: requires every object key at every
/// nesting depth to be a non-empty printable 7-bit ASCII schema key
/// (`0x20..=0x7E`, no escape sequences). Used on `qor.lounge.inbox.v1`
/// and `qor.bundle.v2` payloads.
pub fn validate_ascii_keys_v2(raw: &[u8]) -> Result<(), VerifyError> {
    validate_v2(raw)?;
    let mut sc = Scanner::new(raw);
    check_ascii_keys_value(&mut sc, 0)?;
    if !sc.at_eof() {
        return Err(VerifyError::JsonParseError);
    }
    Ok(())
}

/// Require top-level `field` to be present as a canonical decimal-string
/// `u64` on validated canonical Qor-JCS-v2 JSON.
pub fn require_decimal_u64_field_v2(raw: &[u8], field: &str) -> Result<u64, VerifyError> {
    match find_field_v2(raw, field)? {
        FieldStatus::Present(v) => parse_u64_decimal_str(v),
        FieldStatus::Absent | FieldStatus::Null => Err(VerifyError::SchemaError),
    }
}

/// Validate that every present top-level field named in `counter_fields`
/// encodes its 64-bit counter as a canonical base-10 ASCII string, while
/// enforcing 7-bit ASCII schema keys across the entire JSON document.
/// Explicit `null` values on named counter fields are rejected.
pub fn validate_decimal_u64_fields_v2(
    raw: &[u8],
    counter_fields: &[&str],
) -> Result<(), VerifyError> {
    validate_ascii_keys_v2(raw)?;
    for &field in counter_fields {
        match find_field_v2(raw, field)? {
            FieldStatus::Present(v) => {
                parse_u64_decimal_str(v)?;
            }
            FieldStatus::Absent => {}
            FieldStatus::Null => return Err(VerifyError::SchemaError),
        }
    }
    Ok(())
}

fn is_lower_hex_quoted(v: &[u8], expected_len: usize) -> bool {
    v.len() == expected_len + 2
        && v[0] == b'"'
        && v[v.len() - 1] == b'"'
        && v[1..v.len() - 1]
            .iter()
            .all(|&b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn is_valid_seat_quoted(v: &[u8]) -> bool {
    if v.len() < 3 || v.len() > 130 || v[0] != b'"' || v[v.len() - 1] != b'"' {
        return false;
    }
    let body = &v[1..v.len() - 1];
    body.iter()
        .all(|&b| (0x21..=0x7e).contains(&b) && b != b'\\' && b != b'"')
}

/// Validate a `qor.lounge.inbox.v1` outbox payload: strict Qor-JCS-v2,
/// 7-bit ASCII keys throughout, `schema == "qor.lounge.inbox.v1"`,
/// non-empty ASCII `seat`, dual-pinned `head_sha` (40- or 64-lowercase-hex)
/// and `tree_sha256` (64-lowercase-hex), and required 64-bit decimal-string
/// counters (`host_epoch`, `epoch_hop_seq`, `kel_seq`).
pub fn validate_outbox_payload_v2(raw: &[u8]) -> Result<(), VerifyError> {
    validate_ascii_keys_v2(raw)?;
    match find_field_v2(raw, "schema")? {
        FieldStatus::Present(v) if v == b"\"qor.lounge.inbox.v1\"" => {}
        _ => return Err(VerifyError::SchemaError),
    }
    match find_field_v2(raw, "seat")? {
        FieldStatus::Present(v) if is_valid_seat_quoted(v) => {}
        _ => return Err(VerifyError::SchemaError),
    }
    match find_field_v2(raw, "head_sha")? {
        FieldStatus::Present(v) if is_lower_hex_quoted(v, 40) || is_lower_hex_quoted(v, 64) => {}
        _ => return Err(VerifyError::SchemaError),
    }
    match find_field_v2(raw, "tree_sha256")? {
        FieldStatus::Present(v) if is_lower_hex_quoted(v, 64) => {}
        _ => return Err(VerifyError::SchemaError),
    }
    for &field in OUTBOX_COUNTER_FIELDS {
        require_decimal_u64_field_v2(raw, field)?;
    }
    Ok(())
}
