package cleanroom

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"qorhub.dev/verifiers/go-cleanroom/internal/qordse"
	"qorhub.dev/verifiers/go-cleanroom/internal/qorjcs"
	"qorhub.dev/verifiers/go-cleanroom/internal/qorkel"
	"qorhub.dev/verifiers/go-cleanroom/internal/qorverdict"
)

type advExpect struct {
	Verdict     string `json:"verdict"`
	Error       string `json:"error"`
	MaxCpuUs    int64  `json:"max_cpu_us"`
	MaxMemBytes int64  `json:"max_mem_bytes"`
}

type advVector struct {
	ID       string         `json:"id"`
	Name     string         `json:"name"`
	Category string         `json:"category"`
	Op       string         `json:"op"`
	Input    map[string]any `json:"input"`
	Expect   advExpect      `json:"expect"`
}

type advCorpus struct {
	Schema  string      `json:"schema"`
	Count   int         `json:"count"`
	Vectors []advVector `json:"vectors"`
}

func classifyJcsError(raw []byte, err error) string {
	if err == nil {
		return "NONE"
	}
	var jerr *qorjcs.Error
	if errors.As(err, &jerr) {
		switch jerr.Class {
		case qorjcs.ErrBOM:
			return "BOM_FORBIDDEN"
		case qorjcs.ErrCR:
			return "CR_FORBIDDEN"
		case qorjcs.ErrFloat:
			return "FLOAT_FORBIDDEN"
		case qorjcs.ErrNegZero:
			return "NEGATIVE_ZERO_FORBIDDEN"
		case qorjcs.ErrIntRange:
			return "INT_OUT_OF_RANGE"
		case qorjcs.ErrDuplicate:
			return "DUPLICATE_KEY"
		case qorjcs.ErrConstant:
			return "NAN_OR_INFINITY_FORBIDDEN"
		case qorjcs.ErrNonCanonical:
			return "NON_CANONICAL_BYTES"
		case qorjcs.ErrMemberOverflow:
			return "OBJECT_MEMBER_OVERFLOW"
		}
	}
	if bytes.HasPrefix(raw, []byte{0xef, 0xbb, 0xbf}) {
		return "BOM_FORBIDDEN"
	}
	if bytes.IndexByte(raw, '\r') >= 0 {
		return "CR_FORBIDDEN"
	}
	if !utf8.Valid(raw) {
		return "JSON_PARSE_ERROR"
	}
	return "JSON_PARSE_ERROR"
}

func decodeHexField(t *testing.T, m map[string]any, key string) []byte {
	t.Helper()
	s, ok := m[key].(string)
	if !ok {
		t.Fatalf("missing string field %s", key)
	}
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatalf("hex decode %s: %v", key, err)
	}
	return b
}

func decodeIntField(t *testing.T, m map[string]any, key string) int {
	t.Helper()
	n, ok := m[key].(json.Number)
	if !ok {
		t.Fatalf("missing int field %s", key)
	}
	v, err := n.Int64()
	if err != nil {
		t.Fatalf("int %s: %v", key, err)
	}
	return int(v)
}

func decodeJSONMap(raw []byte) (map[string]any, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var m map[string]any
	if err := dec.Decode(&m); err != nil {
		return nil, err
	}
	return m, nil
}

func evalAdversarialGo(t *testing.T, v advVector) (string, string) {
	switch v.Op {
	case "jcs_validate":
		raw := decodeHexField(t, v.Input, "raw_hex")
		canon, err := qorjcs.ParseBytes(raw, 32)
		if err != nil {
			return "FAIL_NON_CANONICAL_JCS", classifyJcsError(raw, err)
		}
		if !bytes.Equal(canon, raw) {
			if bytes.ContainsAny(raw, " \t\n") {
				return "FAIL_NON_CANONICAL_JCS", "NON_CANONICAL_BYTES"
			}
			return "FAIL_NON_CANONICAL_JCS", "KEY_ORDER_INVALID"
		}
		return "PASS", "NONE"

	case "jcs_canonicalize":
		raw := decodeHexField(t, v.Input, "raw_hex")
		capN := decodeIntField(t, v.Input, "out_cap")
		canon, err := qorjcs.ParseBytes(raw, 32)
		if err != nil {
			return "FAIL_NON_CANONICAL_JCS", classifyJcsError(raw, err)
		}
		if len(canon) > capN {
			return "FAIL_NON_CANONICAL_JCS", "BUFFER_TOO_SMALL"
		}
		return "PASS", "NONE"

	case "b64url_decode":
		raw := decodeHexField(t, v.Input, "raw_hex")
		capN := decodeIntField(t, v.Input, "out_cap")
		dec, err := qordse.DecodeB64URLStrict(string(raw))
		if err != nil {
			return "FAIL_NON_CANONICAL_JCS", "BASE64URL_INVALID"
		}
		if len(dec) > capN {
			return "FAIL_NON_CANONICAL_JCS", "BUFFER_TOO_SMALL"
		}
		return "PASS", "NONE"

	case "pae_write":
		ptype := decodeHexField(t, v.Input, "ptype_hex")
		payload := decodeHexField(t, v.Input, "payload_hex")
		capN := decodeIntField(t, v.Input, "out_cap")
		pae, err := qordse.PAE(string(ptype), payload)
		if err != nil {
			return "FAIL_NON_CANONICAL_JCS", "SCHEMA_ERROR"
		}
		if len(pae) > capN {
			return "FAIL_NON_CANONICAL_JCS", "BUFFER_TOO_SMALL"
		}
		return "PASS", "NONE"

	case "kel_validate":
		evRaw := decodeHexField(t, v.Input, "event_hex")
		m, err := decodeJSONMap(evRaw)
		if err != nil {
			return "FAIL_KEL_DUPLICITY", "SCHEMA_ERROR"
		}
		if err := qorkel.ValidateEvent(m); err != nil {
			return "FAIL_KEL_DUPLICITY", "SCHEMA_ERROR"
		}
		return "PASS", "NONE"

	case "kel_chain":
		arr, ok := v.Input["events_hex"].([]any)
		if !ok {
			t.Fatalf("events_hex not array")
		}
		evs := make([]map[string]any, 0, len(arr))
		for _, item := range arr {
			b, err := hex.DecodeString(item.(string))
			if err != nil {
				return "FAIL_KEL_DUPLICITY", "SCHEMA_ERROR"
			}
			m, err := decodeJSONMap(b)
			if err != nil {
				return "FAIL_KEL_DUPLICITY", "SCHEMA_ERROR"
			}
			evs = append(evs, m)
		}
		if _, err := qorkel.CheckChain(evs); err != nil {
			msg := strings.ToLower(err.Error())
			if strings.Contains(msg, "prev") || strings.Contains(msg, "hash") || strings.Contains(msg, "digest") {
				return "FAIL_KEL_DUPLICITY", "PREV_HASH_MISMATCH"
			}
			if strings.Contains(msg, "seq") {
				return "FAIL_KEL_DUPLICITY", "SEQ_GAP"
			}
			return "FAIL_KEL_DUPLICITY", "SCHEMA_ERROR"
		}
		return "PASS", "NONE"

	case "kel_duplicity":
		arr, ok := v.Input["events_hex"].([]any)
		if !ok {
			t.Fatalf("events_hex not array")
		}
		evs := make([]map[string]any, 0, len(arr))
		for _, item := range arr {
			b, err := hex.DecodeString(item.(string))
			if err != nil {
				return "FAIL_KEL_DUPLICITY", "SCHEMA_ERROR"
			}
			m, err := decodeJSONMap(b)
			if err != nil {
				return "FAIL_KEL_DUPLICITY", "SCHEMA_ERROR"
			}
			evs = append(evs, m)
		}
		dup, err := qorkel.DetectDuplicity(evs)
		if err != nil {
			return "FAIL_KEL_DUPLICITY", "SCHEMA_ERROR"
		}
		if dup {
			return "FAIL_KEL_DUPLICITY", "PREV_HASH_MISMATCH"
		}
		return "PASS", "NONE"

	case "verdict_derive":
		recRaw := decodeHexField(t, v.Input, "record_hex")
		m, err := decodeJSONMap(recRaw)
		if err != nil {
			return "FAIL_NON_CANONICAL_JCS", "SCHEMA_ERROR"
		}
		if err := qorverdict.ValidateRecord(m); err != nil {
			return "FAIL_NON_CANONICAL_JCS", "SCHEMA_ERROR"
		}
		return qorverdict.DeriveVerdict(m), "NONE"

	default:
		t.Fatalf("unsupported op %s", v.Op)
		return "", ""
	}
}

func TestQorJcsRecursiveMaxMembers(t *testing.T) {
	var inner strings.Builder
	inner.WriteByte('{')
	for i := 0; i <= qorjcs.MaxMembers; i++ {
		if i > 0 {
			inner.WriteByte(',')
		}
		fmt.Fprintf(&inner, `"k%03d":%d`, i, i)
	}
	inner.WriteByte('}')

	// Nested inside an object AND nested inside an array element.
	cases := []string{
		fmt.Sprintf(`{"outer":%s}`, inner.String()),
		fmt.Sprintf("[%s]", inner.String()),
	}
	for _, raw := range cases {
		_, err := qorjcs.ParseBytes([]byte(raw), 32)
		if err == nil {
			t.Fatalf("expected ErrMemberOverflow for nested >%d-member object", qorjcs.MaxMembers)
		}
		var jerr *qorjcs.Error
		if !errors.As(err, &jerr) || jerr.Class != qorjcs.ErrMemberOverflow {
			t.Fatalf("expected ErrMemberOverflow, got %v", err)
		}
	}
}

func TestWaveW5AdversarialV1(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("..", "..", "docs", "specs", "v2", "vectors", "adversarial.v1.json"))
	if err != nil {
		t.Fatalf("read adversarial.v1.json: %v", err)
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	var corpus advCorpus
	if err := dec.Decode(&corpus); err != nil {
		t.Fatalf("decode adversarial.v1.json: %v", err)
	}
	if corpus.Schema != "qor.adversarial.v1" || len(corpus.Vectors) < 30 {
		t.Fatalf("unexpected corpus schema=%s count=%d", corpus.Schema, len(corpus.Vectors))
	}

	var failures []string
	var outBuf strings.Builder
	var maxCpu int64
	var maxMem int64
	var mBefore, mAfter runtime.MemStats

	for _, v := range corpus.Vectors {
		runtime.ReadMemStats(&mBefore)
		t0 := time.Now()
		gotV, gotE := evalAdversarialGo(t, v)
		cpuUs := time.Since(t0).Microseconds()
		runtime.ReadMemStats(&mAfter)
		var memBytes int64
		if mAfter.TotalAlloc > mBefore.TotalAlloc {
			memBytes = int64(mAfter.TotalAlloc - mBefore.TotalAlloc)
		}

		if gotV != v.Expect.Verdict || gotE != v.Expect.Error {
			failures = append(failures, fmt.Sprintf("%s (%s): got (%s, %s) want (%s, %s)",
				v.ID, v.Name, gotV, gotE, v.Expect.Verdict, v.Expect.Error))
		}
		if cpuUs > v.Expect.MaxCpuUs {
			t.Fatalf("%s cpu budget exceeded: %dus > %dus", v.ID, cpuUs, v.Expect.MaxCpuUs)
		}
		if memBytes > v.Expect.MaxMemBytes {
			t.Fatalf("%s mem budget exceeded: %dB > %dB", v.ID, memBytes, v.Expect.MaxMemBytes)
		}
		if cpuUs > maxCpu {
			maxCpu = cpuUs
		}
		if memBytes > maxMem {
			maxMem = memBytes
		}
		outBuf.WriteString(fmt.Sprintf(
			`{"backend":"go","id":"%s","name":"%s","verdict":"%s","error":"%s","cpu_us":%d,"mem_bytes":%d}`,
			v.ID, v.Name, gotV, gotE, cpuUs, memBytes,
		))
		outBuf.WriteByte('\n')
	}

	if outPath := strings.TrimSpace(os.Getenv("QOR_ADVERSARIAL_OUT")); outPath != "" {
		if err := os.WriteFile(outPath, []byte(outBuf.String()), 0644); err != nil {
			t.Fatalf("write QOR_ADVERSARIAL_OUT: %v", err)
		}
	}
	if len(failures) > 0 {
		t.Fatalf("Go qor.adversarial.v1 failures (%d/%d):\n%s", len(failures), len(corpus.Vectors), strings.Join(failures, "\n"))
	}
	t.Logf("go qor.adversarial.v1: %d/%d PASS (max_cpu_us=%d, max_mem_bytes=%d)", len(corpus.Vectors), len(corpus.Vectors), maxCpu, maxMem)
}
