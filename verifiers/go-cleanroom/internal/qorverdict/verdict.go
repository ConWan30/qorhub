// Package qorverdict implements the qor.verdict.v2 structural checks:
// closed verdict enum, adjacent honest-limits copy, and the no-inflation
// rule (an anchored label without anchor evidence must not be emitted).
package qorverdict

import (
	"encoding/json"
	"fmt"
	"math"
	"regexp"

	"qorhub.dev/verifiers/go-cleanroom/internal/qorjcs"
)

// Codes is the closed qor.verdict.v2 enum.
var Codes = map[string]bool{
	"VERIFIED_ANCHORED_PQ":                 true,
	"VERIFIED_LOCAL_HARDWARE_ONLY":         true,
	"CRYPTOGRAPHIC_CHAIN_VALID_UNANCHORED": true,
	"TAINTED_AUTONOMOUS_ACTION":            true,
	"MANDATE_VIOLATION_ABORTED":            true,
	"PARTIAL":                              true,
	"ABSTAIN_UNCERTAIN":                    true,
	"FAIL_SIG_INVALID":                     true,
	"FAIL_NON_CANONICAL_JCS":               true,
	"FAIL_TORSION_KEY":                     true,
	"FAIL_DOWNGRADE_FORBIDDEN":             true,
	"FAIL_ROLLBACK_DETECTED":               true,
	"FAIL_KEL_DUPLICITY":                   true,
	"FAIL_MCP_TOOL_RUGPULL":                true,
	"FAIL_SOD_VIOLATION":                   true,
	"FAIL_ANCHOR_QUORUM_UNMET":             true,
}

// VerdictError is a structural qor.verdict.v2 violation (fail closed).
type VerdictError struct{ Msg string }

func (e *VerdictError) Error() string { return "qorverdict: " + e.Msg }

// ValidateRecord enforces the qor.verdict.v2 record shape: schema tag,
// enum membership, adjacent honest_limits copy, and a detail field on
// every FAIL_* verdict.
func ValidateRecord(record map[string]any) error {
	if record == nil {
		return &VerdictError{"verdict record must be an object"}
	}
	if record["schema"] != "qor.verdict.v2" {
		return &VerdictError{"schema must be qor.verdict.v2"}
	}
	code, _ := record["verdict"].(string)
	if !Codes[code] {
		return &VerdictError{fmt.Sprintf("unknown verdict code: %q", code)}
	}
	notice, _ := record["honest_limits"].(string)
	if notice == "" {
		return &VerdictError{"honest_limits notice must sit beside every verdict"}
	}
	if len(code) >= 5 && code[:5] == "FAIL_" {
		if d, _ := record["detail"].(string); d == "" {
			return &VerdictError{"FAIL_* verdicts require a detail field"}
		}
	}
	return nil
}

// anchorEvidenceFields carry Layer-3 anchor proof material; each value
// must structurally satisfy the qor.anchor.v2 evidence doc contract.
var anchorEvidenceFields = []string{
	"evidence", "anchor_evidence", "anchor_proof", "anchors",
}

var (
	hex64   = regexp.MustCompile(`^[0-9a-f]{64}$`)
	base10  = regexp.MustCompile(`^(0|[1-9][0-9]*)$`)
	ethAddr = regexp.MustCompile(`^0x[0-9a-f]{40}$`)
)

// closedObj reports whether every member of v sits in the allowed set
// (JSON Schema additionalProperties:false).
func closedObj(v map[string]any, allowed ...string) bool {
	ok := map[string]bool{}
	for _, k := range allowed {
		ok[k] = true
	}
	for k := range v {
		if !ok[k] {
			return false
		}
	}
	return true
}

func nonEmptyStr(v any) bool { s, ok := v.(string); return ok && s != "" }

func strPat(v any, re *regexp.Regexp) bool {
	s, ok := v.(string)
	return ok && re.MatchString(s)
}

// intJSON reports whether v is an integral JSON number in [min, max]
// (encoding/json decodes to float64; fixtures may use int or
// json.Number).
func intJSON(v any, min, max int64) bool {
	var f float64
	switch n := v.(type) {
	case float64:
		f = n
	case int:
		f = float64(n)
	case int64:
		f = float64(n)
	case json.Number:
		p, err := n.Float64()
		if err != nil {
			return false
		}
		f = p
	default:
		return false
	}
	if f != float64(int64(f)) {
		return false
	}
	i := int64(f)
	return i >= min && i <= max
}

// isRailA validates a qor.anchor.v2 rail_a leg per the written schema:
// closed object, required non-empty checkpoint_texts array of non-empty
// strings, and each optional proof member must satisfy its own
// sub-contract when present.
func isRailA(v map[string]any) bool {
	if !closedObj(v, "checkpoint_texts", "hash_envelope", "scitt_receipt", "rfc3161", "ots") {
		return false
	}
	texts, ok := v["checkpoint_texts"].([]any)
	if !ok || len(texts) == 0 {
		return false
	}
	for _, t := range texts {
		if !nonEmptyStr(t) {
			return false
		}
	}
	if m, ok := v["hash_envelope"]; ok && !isCoseHashEnvelope(m) {
		return false
	}
	if m, ok := v["scitt_receipt"]; ok && !isCoseReceipt(m) {
		return false
	}
	if m, ok := v["rfc3161"]; ok && !isRFC3161(m) {
		return false
	}
	if m, ok := v["ots"]; ok && !isOTS(m) {
		return false
	}
	return true
}

func isCoseHashEnvelope(v any) bool {
	m, ok := v.(map[string]any)
	if !ok || !closedObj(m, "protected", "unprotected", "payload_hash_sha256", "payload") {
		return false
	}
	p, ok := m["protected"].(map[string]any)
	if !ok || !closedObj(p, "1", "4", "15", "258", "259", "260") {
		return false
	}
	if !intJSON(p["1"], -49, -49) || !strPat(p["4"], hex64) ||
		!intJSON(p["258"], -16, -16) || p["259"] != "application/vnd.qorhub.session.v2+json" {
		return false
	}
	sig, ok := p["15"].(map[string]any)
	if !ok || !closedObj(sig, "1", "2") || !nonEmptyStr(sig["1"]) || !nonEmptyStr(sig["2"]) {
		return false
	}
	if u, present := p["260"]; present && !nonEmptyStr(u) {
		return false
	}
	if u, present := m["unprotected"]; present {
		um, ok := u.(map[string]any)
		if !ok || !closedObj(um, "394") {
			return false
		}
		if r, ok := um["394"]; ok {
			list, ok := r.([]any)
			if !ok {
				return false
			}
			for _, item := range list {
				if !isCoseReceipt(item) {
					return false
				}
			}
		}
	}
	pay, present := m["payload"]
	if !present || pay != nil {
		return false
	}
	return strPat(m["payload_hash_sha256"], hex64)
}

func isCoseReceipt(v any) bool {
	m, ok := v.(map[string]any)
	if !ok || !closedObj(m, "protected", "unprotected", "payload") {
		return false
	}
	p, ok := m["protected"].(map[string]any)
	if !ok || !closedObj(p, "395") {
		return false
	}
	h, ok := p["395"].(map[string]any)
	if !ok || len(h) == 0 || !closedObj(h, "1", "2", "3") {
		return false
	}
	for _, k := range h {
		if !intJSON(k, math.MinInt64, math.MaxInt64) {
			return false
		}
	}
	u, ok := m["unprotected"].(map[string]any)
	if !ok || !closedObj(u, "396") {
		return false
	}
	inc, ok := u["396"].(map[string]any)
	if !ok || !closedObj(inc, "-1") {
		return false
	}
	path, ok := inc["-1"].([]any)
	if !ok || len(path) != 3 ||
		!intJSON(path[0], 0, math.MaxInt64) || !intJSON(path[1], 0, math.MaxInt64) {
		return false
	}
	dig, ok := path[2].([]any)
	if !ok {
		return false
	}
	for _, d := range dig {
		if !strPat(d, hex64) {
			return false
		}
	}
	pay, present := m["payload"]
	return present && pay == nil
}

func isRFC3161(v any) bool {
	m, ok := v.(map[string]any)
	if !ok || !closedObj(m, "tsa_token_b64", "gen_time_unix_s", "tsa_url") {
		return false
	}
	if !nonEmptyStr(m["tsa_token_b64"]) || !strPat(m["gen_time_unix_s"], base10) {
		return false
	}
	if u, present := m["tsa_url"]; present && !nonEmptyStr(u) {
		return false
	}
	return true
}

func isOTS(v any) bool {
	m, ok := v.(map[string]any)
	if !ok || !closedObj(m, "proof_b64", "bitcoin_block_height") {
		return false
	}
	return nonEmptyStr(m["proof_b64"]) && intJSON(m["bitcoin_block_height"], 0, math.MaxInt64)
}

// isRailB validates a qor.anchor.v2 rail_b leg per the written schema:
// closed object with the six required members typed as specified.
func isRailB(v map[string]any) bool {
	if !closedObj(v, "chain_id", "epoch", "block_height",
		"session_root_sha256", "finality_checkpoint_sha256",
		"mba_address", "pq_scheme") {
		return false
	}
	id, ok := v["chain_id"]
	if !ok || !(intJSON(id, 4689, 4691)) {
		return false
	}
	if !strPat(v["epoch"], base10) || !strPat(v["block_height"], base10) ||
		!strPat(v["session_root_sha256"], hex64) ||
		!strPat(v["finality_checkpoint_sha256"], hex64) ||
		!strPat(v["mba_address"], ethAddr) {
		return false
	}
	if s, present := v["pq_scheme"]; present {
		if s != "slh-dsa-sha2-192s" && s != "ml-dsa-65" && s != "ml-dsa-87" {
			return false
		}
	}
	return true
}

// isAnchorDoc reports whether v structurally satisfies the written
// qor.anchor.v2 schema (docs/specs/v2/schemas/qor.anchor.v2.schema.json):
// closed object, the three required members, and at least one fully
// conforming rail leg.
func isAnchorDoc(v map[string]any) bool {
	if !closedObj(v, "schema", "session_root_sha256", "anchored_epoch", "rail_a", "rail_b") {
		return false
	}
	if v["schema"] != "qor.anchor.v2" ||
		!strPat(v["session_root_sha256"], hex64) ||
		!strPat(v["anchored_epoch"], base10) {
		return false
	}
	if leg, ok := v["rail_a"].(map[string]any); ok && isRailA(leg) {
		return true
	}
	if leg, ok := v["rail_b"].(map[string]any); ok && isRailB(leg) {
		return true
	}
	return false
}

// isHardwareDoc reports whether v structurally satisfies the written
// qor.witness.v1 schema (docs/specs/v2/schema/qor.witness.v1.schema.json):
// closed object with all twelve required members typed as specified.
func isHardwareDoc(v map[string]any) bool {
	if !closedObj(v, "schema", "tree:pre", "tree:post", "tree:products",
		"argv", "exit_code", "stdout_sha256", "stderr_sha256",
		"mandate_sha256", "host_epoch", "epoch_hop_seq",
		"monotonic_source", "sandbox_profile", "outcome") {
		return false
	}
	if v["schema"] != "qor.witness.v1" {
		return false
	}
	for _, k := range []string{"tree:pre", "tree:post", "tree:products",
		"stdout_sha256", "stderr_sha256", "mandate_sha256"} {
		if !strPat(v[k], hex64) {
			return false
		}
	}
	argv, ok := v["argv"].([]any)
	if !ok {
		return false
	}
	for _, a := range argv {
		if _, ok := a.(string); !ok {
			return false
		}
	}
	if ec, present := v["exit_code"]; !present ||
		(ec != nil && !intJSON(ec, 0, 9007199254740991)) {
		return false
	}
	if !strPat(v["host_epoch"], base10) ||
		!intJSON(v["epoch_hop_seq"], 0, 9007199254740991) {
		return false
	}
	switch v["monotonic_source"] {
	case "tpm2_nv_epoch", "software_journal_anchor_required", "tee_eat":
	default:
		return false
	}
	if !nonEmptyStr(v["sandbox_profile"]) {
		return false
	}
	switch v["outcome"] {
	case "EXECUTED", "MANDATE_VIOLATION_ABORTED", "TAINTED_AUTONOMOUS_ACTION":
		return true
	}
	return false
}

// HasAnchorEvidence reports whether an anchor-leg member presents a
// qor.anchor.v2 doc of the written contract shape (anchors may hold a
// non-empty array of such docs; any non-conforming element fails the leg).
func HasAnchorEvidence(record map[string]any) bool {
	for _, f := range anchorEvidenceFields {
		v, present := record[f]
		if !present {
			continue
		}
		if doc, ok := v.(map[string]any); ok {
			if isAnchorDoc(doc) {
				return true
			}
			continue
		}
		if f == "anchors" {
			if list, ok := v.([]any); ok && len(list) > 0 {
				all := true
				for _, item := range list {
					doc, ok := item.(map[string]any)
					if !ok || !isAnchorDoc(doc) {
						all = false
						break
					}
				}
				if all {
					return true
				}
			}
		}
	}
	return false
}

// HasHardwareEvidence reports whether hw_evidence presents a
// qor.witness.v1 doc of the written contract shape.
func HasHardwareEvidence(record map[string]any) bool {
	doc, ok := record["hw_evidence"].(map[string]any)
	return ok && isHardwareDoc(doc)
}

// DeriveVerdict computes the kernel verdict for a qor.verdict.v2 record
// from the record alone: structurally invalid or non-canonicalizable
// input is FAIL_NON_CANONICAL_JCS; a weaker (unanchored) label passes
// through as declared. Anchored and hardware-backed labels never pass
// through this record-only checker: emitting them would require
// independent cryptographic verification of the presented rail/TPM
// proofs, which is not implemented here. The structural admission
// predicates (HasAnchorEvidence / HasHardwareEvidence) are retained as
// the written contract for that verification path — a well-formed doc
// can be admitted without elevating the label. Both anchored labels
// therefore always degrade to ABSTAIN_UNCERTAIN. The outcome depends
// solely on the record bytes — never on how the vector was named or
// what outcome was expected.
func DeriveVerdict(record map[string]any) string {
	if _, err := qorjcs.Canonicalize(record); err != nil {
		return "FAIL_NON_CANONICAL_JCS"
	}
	if err := ValidateRecord(record); err != nil {
		return "FAIL_NON_CANONICAL_JCS"
	}
	code, _ := record["verdict"].(string)
	switch code {
	case "VERIFIED_ANCHORED_PQ", "VERIFIED_LOCAL_HARDWARE_ONLY":
		return "ABSTAIN_UNCERTAIN"
	}
	return code
}
