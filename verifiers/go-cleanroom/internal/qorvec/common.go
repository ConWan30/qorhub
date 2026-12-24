// Package qorvec is the single source of truth for conformance-vector
// row evaluation. The Go tests and cmd/qorhub-go-check both consume
// these evaluators; no pass/fail predicate lives anywhere else.
package qorvec

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"

	"qorhub.dev/verifiers/go-cleanroom/internal/qordse"
	"qorhub.dev/verifiers/go-cleanroom/internal/qorjcs"
)

// Outcome is the produced verdict for one vector row.
type Outcome struct {
	// Got is the produced verdict token (PASS, FAIL_*, a REJECT_* code,
	// a task state, or ExtensionSupportRequiredError). "MISMATCH: ..."
	// marks a value-equality failure against the expect block.
	Got    string
	Detail string
}

// Mismatch builds an Outcome for an expect-field value comparison that
// failed (a test-suite failure, not a produced verdict).
func Mismatch(format string, args ...any) Outcome {
	return Outcome{Got: fmt.Sprintf("MISMATCH: "+format, args...)}
}

// CheckCorpusShape enforces the frozen corpus contract before any
// verdict is compared: exactly wantCount rows, every required field
// present as a unique non-empty string on every row. An empty, short,
// overlong, or duplicated corpus fails closed — the caller refuses to
// report parity from it. Shared by cmd/qorhub-go-check and the Go test
// suites; requiredFields encodes each corpus's label shape
// (conformance.v2: name+id; conformance.v0: id; lounge-a2a-v1: name).
func CheckCorpusShape(rows []map[string]any, wantCount int, requiredFields []string) error {
	if len(rows) == 0 {
		return fmt.Errorf("corpus is empty, want exactly %d rows", wantCount)
	}
	if len(rows) != wantCount {
		return fmt.Errorf("row count %d, want exactly %d", len(rows), wantCount)
	}
	seen := make([]map[string]bool, len(requiredFields))
	for i := range seen {
		seen[i] = map[string]bool{}
	}
	for i, row := range rows {
		label, _ := row["name"].(string)
		if label == "" {
			label, _ = row["id"].(string)
		}
		for j, field := range requiredFields {
			v, _ := row[field].(string)
			if v == "" {
				return fmt.Errorf("row %d (%s): missing required field %q", i, label, field)
			}
			if seen[j][v] {
				return fmt.Errorf("row %d (%s): duplicate %s %q", i, label, field, v)
			}
			seen[j][v] = true
		}
	}
	return nil
}

func okPass() Outcome { return Outcome{Got: "PASS"} }

func hexBytes(row map[string]any, field string) ([]byte, error) {
	s, _ := row[field].(string)
	b, err := hex.DecodeString(s)
	if err != nil {
		return nil, fmt.Errorf("row field %q is not hex: %w", field, err)
	}
	return b, nil
}

func hexStr(b []byte) string { return hex.EncodeToString(b) }

func sha256Hex(b []byte) string { return fmt.Sprintf("%x", sha256.Sum256(b)) }

func strField(row map[string]any, field string) string {
	s, _ := row[field].(string)
	return s
}

func expectStr(expect map[string]any, field string) string {
	s, _ := expect[field].(string)
	return s
}

func asMap(v any) map[string]any {
	m, _ := v.(map[string]any)
	return m
}

func asList(v any) []any {
	l, _ := v.([]any)
	return l
}

func asStringList(v any) []string {
	if ss, ok := v.([]string); ok {
		return ss
	}
	items, _ := v.([]any)
	out := make([]string, 0, len(items))
	for _, item := range items {
		if s, ok := item.(string); ok {
			out = append(out, s)
		}
	}
	return out
}

func toInt64(v any) int64 {
	switch n := v.(type) {
	case json.Number:
		i, _ := n.Int64()
		return i
	case float64:
		return int64(n)
	case int:
		return int64(n)
	case int64:
		return n
	}
	return 0
}

// equalStringSet compares a produced string list to an expected list
// (order-sensitive).
func equalStringSet(got []string, want any) bool {
	wantList := asStringList(want)
	if got == nil {
		got = []string{}
	}
	if len(got) != len(wantList) {
		return false
	}
	for i := range got {
		if got[i] != wantList[i] {
			return false
		}
	}
	return true
}

// HopPAE mirrors the generator's _hop_pae(i): a qor.witness.v1 payload
// {"host_seq": i, "schema": "qor.witness.v1"} inside a witness PAE.
func HopPAE(i int64) ([]byte, error) {
	payload, err := qorjcs.Canonicalize(map[string]any{
		"host_seq": i,
		"schema":   "qor.witness.v1",
	})
	if err != nil {
		return nil, err
	}
	return qordse.PAE("application/vnd.qorhub.witness.v1+json", payload)
}
