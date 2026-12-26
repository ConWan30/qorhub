// Package qorjcs implements Qor-JCS-v2, the hardened RFC 8785 (JCS) subset
// defined by docs/specs/v2/QOR_JCS_V2.md section 1.
//
// Syntactic tokenization is delegated to the standard library
// encoding/json/jsontext decoder (duplicate-name rejection, UTF-8 validity,
// surrogate-pair grammar, JSON number grammar). Qor-JCS-v2 semantic
// restrictions are enforced on the token stream: integers only within
// +/-(2^53 - 1), no float/exponent/-0 tokens, unsigned 16-bit UTF-16
// code-unit key ordering, and the RFC 8785 minimal string escape set.
package qorjcs

import (
	"bytes"
	"encoding/json"
	"encoding/json/jsontext"
	"errors"
	"fmt"
	"io"
	"math/big"
	"unicode/utf16"
	"unicode/utf8"
)

// MaxInt is the Qor-JCS-v2 integer bound (2^53 - 1).
var MaxInt = big.NewInt(9007199254740991)

// Class is the fail-closed error category of a strict JCS violation.
type Class string

const (
	ErrBOM          Class = "utf8_bom"         // leading EF BB BF
	ErrCR           Class = "raw_cr"           // raw 0x0D anywhere in input
	ErrSyntax       Class = "json_syntax"      // jsontext grammar violation
	ErrTrailing     Class = "trailing_data"    // bytes after the top-level value
	ErrConstant     Class = "forbidden_const"  // NaN / Infinity literals
	ErrFloat        Class = "float_forbidden"  // '.', 'e' or 'E' in a number token
	ErrNegZero      Class = "negative_zero"    // the bare "-0" token
	ErrIntRange     Class = "int_out_of_range" // outside +/-(2^53 - 1)
	ErrDepth        Class = "depth_over_limit" // nesting deeper than the cap
	ErrDuplicate    Class = "duplicate_key"    // duplicate decoded object name
	ErrSurrogate    Class = "lone_surrogate"   // unpaired UTF-16 surrogate in a value
	ErrUnsupported  Class = "unsupported_type" // Canonicalize() input type
	ErrNonCanonical   Class = "non_canonical"          // input bytes not in canonical form
	ErrMemberOverflow Class = "object_member_overflow" // object exceeds MaxMembers (128)
)

// MaxMembers matches qor-verify-core::jcs_v2::MAX_MEMBERS (128).
const MaxMembers = 128

// Error is a single strict-JCS violation with a stable Class.
type Error struct {
	Class Class
	Msg   string
}

func (e *Error) Error() string { return fmt.Sprintf("qorjcs: %s: %s", e.Class, e.Msg) }

func fail(class Class, format string, args ...any) *Error {
	return &Error{Class: class, Msg: fmt.Sprintf(format, args...)}
}

var decoderOpts = []jsontext.Options{
	jsontext.AllowDuplicateNames(false),
	jsontext.AllowInvalidUTF8(false),
}

// classifyDecode maps a jsontext error to a Class. NaN and Infinity
// literals get their own class; every other grammar violation is
// ErrSyntax.
func classifyDecode(raw []byte, err error) *Error {
	var serr *jsontext.SyntacticError
	if errors.As(err, &serr) {
		off := int(serr.ByteOffset)
		if off >= 0 && off < len(raw) {
			rest := raw[off:]
			if bytes.HasPrefix(rest, []byte("NaN")) || bytes.HasPrefix(rest, []byte("Infinity")) {
				return fail(ErrConstant, "NaN/Infinity literal forbidden")
			}
		}
	}
	if errors.Is(err, jsontext.ErrDuplicateName) {
		return fail(ErrDuplicate, "%s", err.Error())
	}
	return fail(ErrSyntax, "%s", err.Error())
}

// ParseBytes strictly parses raw JSON bytes (RFC 7493 grammar via
// jsontext) and returns the equivalent Qor-JCS-v2 canonical bytes.
// maxDepth caps nested array/object opens; the top-level value is depth 0.
func ParseBytes(raw []byte, maxDepth int) ([]byte, error) {
	if bytes.HasPrefix(raw, []byte{0xEF, 0xBB, 0xBF}) {
		return nil, fail(ErrBOM, "UTF-8 BOM is forbidden")
	}
	if bytes.IndexByte(raw, 0x0D) >= 0 {
		return nil, fail(ErrCR, "raw CR byte is forbidden")
	}
	dec := jsontext.NewDecoder(bytes.NewReader(raw), decoderOpts...)
	val, err := dec.ReadValue()
	if err != nil {
		return nil, classifyDecode(raw, err)
	}
	// jsontext.Value aliases the decoder's internal buffer; the next
	// read would overwrite it. Clone before consuming more input.
	val = val.Clone()
	if _, err := dec.ReadToken(); err != io.EOF {
		if err == nil {
			return nil, fail(ErrTrailing, "trailing tokens after the top-level value")
		}
		return nil, classifyDecode(raw, err)
	}
	walk := jsontext.NewDecoder(bytes.NewReader(val), decoderOpts...)
	return canonValue(walk, 0, maxDepth)
}

type member struct {
	key  []byte // UTF-16BE sort key
	emit []byte // escaped key + ':' + canonical value
}

// utf16SortKey renders a key as UTF-16BE bytes so that bytes.Compare
// sorts by unsigned 16-bit UTF-16 code units (astral planes before
// U+E000..U+FFFF, per Qor-JCS-v2 rule 1).
func utf16SortKey(s string) []byte {
	u16 := utf16.Encode([]rune(s))
	b := make([]byte, 0, 2*len(u16))
	for _, u := range u16 {
		b = append(b, byte(u>>8), byte(u))
	}
	return b
}

// canonValue consumes one value (any token kind) at the given depth and
// emits its canonical form.
func canonValue(dec *jsontext.Decoder, depth, maxDepth int) ([]byte, error) {
	tok, err := dec.ReadToken()
	if err != nil {
		return nil, fail(ErrSyntax, "%s", err.Error())
	}
	switch tok.Kind() {
	case jsontext.KindBeginObject:
		if depth >= maxDepth {
			return nil, fail(ErrDepth, "nesting depth over limit")
		}
		var members []member
		for {
			t, err := dec.ReadToken()
			if err != nil {
				return nil, fail(ErrSyntax, "%s", err.Error())
			}
			if t.Kind() == jsontext.KindEndObject {
				break
			}
			if len(members) >= MaxMembers {
				return nil, fail(ErrMemberOverflow, "object member count exceeds %d", MaxMembers)
			}
			key := t.String()
			val, err := canonValue(dec, depth+1, maxDepth)
			if err != nil {
				return nil, err
			}
			emit := escapeString(key)
			emit = append(emit, ':')
			emit = append(emit, val...)
			members = append(members, member{key: utf16SortKey(key), emit: emit})
		}
		sortMembers(members)
		var buf bytes.Buffer
		buf.WriteByte('{')
		for i, m := range members {
			if i > 0 {
				buf.WriteByte(',')
			}
			buf.Write(m.emit)
		}
		buf.WriteByte('}')
		return buf.Bytes(), nil
	case jsontext.KindBeginArray:
		if depth >= maxDepth {
			return nil, fail(ErrDepth, "nesting depth over limit")
		}
		var buf bytes.Buffer
		buf.WriteByte('[')
		first := true
		for {
			t, err := dec.ReadToken()
			if err != nil {
				return nil, fail(ErrSyntax, "%s", err.Error())
			}
			if t.Kind() == jsontext.KindEndArray {
				break
			}
			val, err := canonTail(dec, t, depth+1, maxDepth)
			if err != nil {
				return nil, err
			}
			if !first {
				buf.WriteByte(',')
			}
			first = false
			buf.Write(val)
		}
		buf.WriteByte(']')
		return buf.Bytes(), nil
	default:
		return canonScalar(tok)
	}
}

// canonTail canonicalizes one array element whose first token was already
// consumed by the enclosing loop.
func canonTail(dec *jsontext.Decoder, tok jsontext.Token, depth, maxDepth int) ([]byte, error) {
	switch tok.Kind() {
	case jsontext.KindBeginObject, jsontext.KindBeginArray:
		if depth >= maxDepth {
			return nil, fail(ErrDepth, "nesting depth over limit")
		}
		var buf bytes.Buffer
		if tok.Kind() == jsontext.KindBeginObject {
			var members []member
			for {
				t, err := dec.ReadToken()
				if err != nil {
					return nil, fail(ErrSyntax, "%s", err.Error())
				}
				if t.Kind() == jsontext.KindEndObject {
					break
				}
				if len(members) >= MaxMembers {
				return nil, fail(ErrMemberOverflow, "object member count exceeds %d", MaxMembers)
			}
			key := t.String()
				val, err := canonValue(dec, depth+1, maxDepth)
				if err != nil {
					return nil, err
				}
				emit := escapeString(key)
				emit = append(emit, ':')
				emit = append(emit, val...)
				members = append(members, member{key: utf16SortKey(key), emit: emit})
			}
			sortMembers(members)
			buf.WriteByte('{')
			for i, m := range members {
				if i > 0 {
					buf.WriteByte(',')
				}
				buf.Write(m.emit)
			}
			buf.WriteByte('}')
			return buf.Bytes(), nil
		}
		buf.WriteByte('[')
		first := true
		for {
			t, err := dec.ReadToken()
			if err != nil {
				return nil, fail(ErrSyntax, "%s", err.Error())
			}
			if t.Kind() == jsontext.KindEndArray {
				break
			}
			val, err := canonTail(dec, t, depth+1, maxDepth)
			if err != nil {
				return nil, err
			}
			if !first {
				buf.WriteByte(',')
			}
			first = false
			buf.Write(val)
		}
		buf.WriteByte(']')
		return buf.Bytes(), nil
	default:
		return canonScalar(tok)
	}
}

// canonScalar checks a leaf token against Qor-JCS-v2 number rules and
// returns its canonical bytes.
func canonScalar(tok jsontext.Token) ([]byte, error) {
	switch tok.Kind() {
	case jsontext.KindNull:
		return []byte("null"), nil
	case jsontext.KindTrue:
		return []byte("true"), nil
	case jsontext.KindFalse:
		return []byte("false"), nil
	case jsontext.KindString:
		return escapeString(tok.String()), nil
	case jsontext.KindNumber:
		return canonNumber(tok.String())
	}
	return nil, fail(ErrSyntax, "unexpected token kind %v", tok.Kind())
}

// canonNumber applies the Qor-JCS-v2 integer gate to one number literal.
func canonNumber(lit string) ([]byte, error) {
	for i := 0; i < len(lit); i++ {
		if c := lit[i]; c == '.' || c == 'e' || c == 'E' {
			return nil, fail(ErrFloat, "float/exponent token forbidden: %s", lit)
		}
	}
	if lit == "-0" {
		return nil, fail(ErrNegZero, "negative zero token forbidden")
	}
	n, ok := new(big.Int).SetString(lit, 10)
	if !ok {
		return nil, fail(ErrSyntax, "invalid number token: %s", lit)
	}
	if n.CmpAbs(MaxInt) > 0 {
		return nil, fail(ErrIntRange, "integer outside +/-(2^53 - 1): %s", lit)
	}
	return []byte(lit), nil
}

// escapeString emits one string with the RFC 8785 minimal escape set.
func escapeString(s string) []byte {
	var buf bytes.Buffer
	buf.WriteByte('"')
	for _, r := range s {
		switch r {
		case '"':
			buf.WriteString(`\"`)
		case '\\':
			buf.WriteString(`\\`)
		case '\b':
			buf.WriteString(`\b`)
		case '\t':
			buf.WriteString(`\t`)
		case '\n':
			buf.WriteString(`\n`)
		case '\f':
			buf.WriteString(`\f`)
		case '\r':
			buf.WriteString(`\r`)
		default:
			if r < 0x20 {
				fmt.Fprintf(&buf, `\u%04x`, r)
			} else {
				buf.WriteRune(r)
			}
		}
	}
	buf.WriteByte('"')
	return buf.Bytes()
}

func sortMembers(members []member) {
	for i := 1; i < len(members); i++ {
		for j := i; j > 0 && bytes.Compare(members[j].key, members[j-1].key) < 0; j-- {
			members[j], members[j-1] = members[j-1], members[j]
		}
	}
}

// Canonicalize serializes a decoded Go value as Qor-JCS-v2 bytes.
// Accepts nil, bool, string, int, int64, uint64, integer-literal strings
// via Literal, []any and map[string]any. Floats fail closed.
func Canonicalize(v any) ([]byte, error) {
	var buf bytes.Buffer
	if err := emitValue(&buf, v); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// Literal is a raw integer literal carried through decoding (e.g. a
// json.Number) that is emitted verbatim after the integer gate.
type Literal = json.Number

func emitValue(buf *bytes.Buffer, v any) error {
	switch x := v.(type) {
	case nil:
		buf.WriteString("null")
	case bool:
		if x {
			buf.WriteString("true")
		} else {
			buf.WriteString("false")
		}
	case string:
		// A Go string carrying a lone surrogate is not valid UTF-8.
		if !utf8.ValidString(x) {
			return fail(ErrSurrogate, "lone surrogate or invalid UTF-8 in string value")
		}
		buf.Write(escapeString(x))
	case json.Number:
		lit, err := canonNumber(string(x))
		if err != nil {
			return err
		}
		buf.Write(lit)
	case int:
		return emitInt(buf, int64(x))
	case int64:
		return emitInt(buf, x)
	case uint64:
		if x > 9007199254740991 {
			return fail(ErrIntRange, "integer outside +/-(2^53 - 1): %d", x)
		}
		fmt.Fprintf(buf, "%d", x)
	case float64:
		return fail(ErrFloat, "FloatForbidden: floats are not permitted in Qor-JCS-v2")
	case []any:
		buf.WriteByte('[')
		for i, item := range x {
			if i > 0 {
				buf.WriteByte(',')
			}
			if err := emitValue(buf, item); err != nil {
				return err
			}
		}
		buf.WriteByte(']')
	case map[string]any:
		members := make([]member, 0, len(x))
		for k, val := range x {
			if !utf8.ValidString(k) {
				return fail(ErrSurrogate, "lone surrogate or invalid UTF-8 in object key")
			}
			var vb bytes.Buffer
			if err := emitValue(&vb, val); err != nil {
				return err
			}
			emit := escapeString(k)
			emit = append(emit, ':')
			emit = append(emit, vb.Bytes()...)
			members = append(members, member{key: utf16SortKey(k), emit: emit})
		}
		sortMembers(members)
		buf.WriteByte('{')
		for i, m := range members {
			if i > 0 {
				buf.WriteByte(',')
			}
			buf.Write(m.emit)
		}
		buf.WriteByte('}')
	default:
		return fail(ErrUnsupported, "unsupported type %T", v)
	}
	return nil
}

func emitInt(buf *bytes.Buffer, n int64) error {
	if n > 9007199254740991 || n < -9007199254740991 {
		return fail(ErrIntRange, "integer outside +/-(2^53 - 1): %d", n)
	}
	fmt.Fprintf(buf, "%d", n)
	return nil
}

// U64String checks that s is a base-10 ASCII encoding within uint64
// range, as required for u64 fields carried as strings (Qor-JCS-v2 rule 3
// and the payload schemas).
func U64String(s string) error {
	if s == "" {
		return fail(ErrIntRange, "empty u64 string")
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return fail(ErrIntRange, "u64 string has non-digit bytes: %q", s)
		}
	}
	n, ok := new(big.Int).SetString(s, 10)
	if !ok || n.Sign() < 0 || n.BitLen() > 64 {
		return fail(ErrIntRange, "u64 string outside uint64 range: %q", s)
	}
	return nil
}
