package cleanroom

import (
	"encoding/json"
	"testing"

	"qorhub.dev/verifiers/go-cleanroom/internal/qorverdict"
)

// anchoredRecord builds a structurally valid qor.verdict.v2 record
// carrying the given evidence member.
func anchoredRecord(field string, evidence any) map[string]any {
	return map[string]any{
		"schema":        "qor.verdict.v2",
		"verdict":       "VERIFIED_ANCHORED_PQ",
		"honest_limits": "Chain and signatures checked.",
		field:           evidence,
	}
}

func anchorDoc() map[string]any {
	return map[string]any{
		"schema":              "qor.anchor.v2",
		"session_root_sha256": "9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f",
		"anchored_epoch":      "42",
		"rail_a":              map[string]any{"checkpoint_texts": []any{"c2sp"}},
	}
}

func anchorDocRailB() map[string]any {
	return map[string]any{
		"schema":              "qor.anchor.v2",
		"session_root_sha256": "9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f",
		"anchored_epoch":      "42",
		"rail_b": map[string]any{
			"chain_id":                   json.Number("4691"),
			"epoch":                      "42",
			"block_height":               "1042",
			"session_root_sha256":        "9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f",
			"finality_checkpoint_sha256": "afafafafafafafafafafafafafafafafafafafafafafafafafafafafafafafaf",
			"mba_address":                "0x64000b64000b64000b64000b64000b64000b6400",
		},
	}
}

// hardwareDoc is a fully conforming qor.witness.v1 doc (all twelve
// required members, enum values within the written sets).
func hardwareDoc() map[string]any {
	root := "9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f"
	return map[string]any{
		"schema":           "qor.witness.v1",
		"tree:pre":         root,
		"tree:post":        root,
		"tree:products":    root,
		"argv":             []any{"run", "test"},
		"exit_code":        json.Number("0"),
		"stdout_sha256":    root,
		"stderr_sha256":    root,
		"mandate_sha256":   root,
		"host_epoch":       "7",
		"epoch_hop_seq":    json.Number("3"),
		"monotonic_source": "tpm2_nv_epoch",
		"sandbox_profile":  "job",
		"outcome":          "EXECUTED",
	}
}

func hardwareRecord(evidence any) map[string]any {
	return map[string]any{
		"schema":        "qor.verdict.v2",
		"verdict":       "VERIFIED_LOCAL_HARDWARE_ONLY",
		"honest_limits": "Hardware epoch source checked.",
		"hw_evidence":   evidence,
	}
}

// Values that are not structured evidence never elevate an anchored
// verdict: the record must stay ABSTAIN_UNCERTAIN.
func TestHasEvidenceRejectsNonStructured(t *testing.T) {
	junk := []any{
		nil,
		false,
		true,
		json.Number("0"),
		json.Number("42"),
		"",
		"   ",
		"junk",
		map[string]any{},
		map[string]any{"junk": 1},
		map[string]any{"schema": "qor.anchor.v2"},
		[]any{},
		[]any{nil},
		[]any{map[string]any{"junk": 1}},
	}
	for _, field := range []string{"evidence", "anchor_evidence", "anchor_proof", "anchors", "hw_evidence"} {
		for i, v := range junk {
			rec := anchoredRecord(field, v)
			if got := qorverdict.DeriveVerdict(rec); got != "ABSTAIN_UNCERTAIN" {
				t.Fatalf("%s[%d]=%v elevated to %s, want ABSTAIN_UNCERTAIN", field, i, v, got)
			}
		}
	}
	// A non-integer number makes the whole record non-canonicalizable:
	// FAIL_NON_CANONICAL_JCS, still never an anchored label.
	for _, field := range []string{"evidence", "anchor_evidence", "anchor_proof", "anchors", "hw_evidence"} {
		rec := anchoredRecord(field, json.Number("1.5"))
		if got := qorverdict.DeriveVerdict(rec); got != "FAIL_NON_CANONICAL_JCS" {
			t.Fatalf("%s float derived %s, want FAIL_NON_CANONICAL_JCS", field, got)
		}
	}
}

// Anchored and hardware-backed labels are never emitted by this
// record-only checker: independent cryptographic verification of the
// presented rail/TPM proofs is not implemented, so even fully
// well-formed evidence documents degrade to ABSTAIN_UNCERTAIN.
func TestAnchoredLabelsAlwaysAbstain(t *testing.T) {
	anchorDocs := map[string]any{
		"rail_a_checkpoint_texts": anchorDoc(),
		"rail_b_full":             anchorDocRailB(),
	}
	for name, doc := range anchorDocs {
		for _, field := range []string{"evidence", "anchor_evidence", "anchor_proof", "anchors"} {
			rec := anchoredRecord(field, doc)
			if got := qorverdict.DeriveVerdict(rec); got != "ABSTAIN_UNCERTAIN" {
				t.Fatalf("%s %s doc derived %s, want ABSTAIN_UNCERTAIN", field, name, got)
			}
		}
	}
	rec := anchoredRecord("anchors", []any{anchorDoc(), anchorDocRailB()})
	if got := qorverdict.DeriveVerdict(rec); got != "ABSTAIN_UNCERTAIN" {
		t.Fatalf("anchors array derived %s, want ABSTAIN_UNCERTAIN", got)
	}
	// Well-formed witness docs — including the software-journal
	// monotonic source — cannot elevate a hardware claim either.
	for _, src := range []string{"tpm2_nv_epoch", "software_journal_anchor_required", "tee_eat"} {
		doc := hardwareDoc()
		doc["monotonic_source"] = src
		if got := qorverdict.DeriveVerdict(hardwareRecord(doc)); got != "ABSTAIN_UNCERTAIN" {
			t.Fatalf("hardware claim with %s doc derived %s, want ABSTAIN_UNCERTAIN", src, got)
		}
	}
	// Matching + cross-type material together still cannot elevate.
	rec = anchoredRecord("evidence", anchorDoc())
	rec["hw_evidence"] = hardwareDoc()
	if got := qorverdict.DeriveVerdict(rec); got != "ABSTAIN_UNCERTAIN" {
		t.Fatalf("anchor+hw evidence derived %s, want ABSTAIN_UNCERTAIN", got)
	}
	// And a witness doc on an anchor-leg field changes nothing.
	for _, field := range []string{"hw_evidence", "evidence"} {
		rec := anchoredRecord(field, hardwareDoc())
		if got := qorverdict.DeriveVerdict(rec); got != "ABSTAIN_UNCERTAIN" {
			t.Fatalf("anchored claim with %s witness doc derived %s, want ABSTAIN_UNCERTAIN", field, got)
		}
	}
}

// Structural admission remains checked even though it cannot elevate:
// the exported predicates still distinguish contract-shaped docs from
// junk, so the evidence gate stays a live contract for a future
// cryptographic verification path.
func TestStructuralAdmissionStillEnforced(t *testing.T) {
	if !qorverdict.HasAnchorEvidence(anchoredRecord("evidence", anchorDoc())) {
		t.Fatal("well-formed rail_a anchor doc not admitted")
	}
	if !qorverdict.HasAnchorEvidence(anchoredRecord("evidence", anchorDocRailB())) {
		t.Fatal("well-formed rail_b anchor doc not admitted")
	}
	if !qorverdict.HasAnchorEvidence(anchoredRecord("anchors", []any{anchorDoc(), anchorDocRailB()})) {
		t.Fatal("anchors array of well-formed docs not admitted")
	}
	// Hardware material is not anchor evidence; anchor material is not
	// hardware evidence (the admission types stay distinct).
	if qorverdict.HasAnchorEvidence(anchoredRecord("hw_evidence", hardwareDoc())) {
		t.Fatal("witness doc admitted as anchor evidence")
	}
	if qorverdict.HasHardwareEvidence(anchoredRecord("evidence", anchorDoc())) {
		t.Fatal("anchor doc admitted as hardware evidence")
	}
	for _, src := range []string{"tpm2_nv_epoch", "software_journal_anchor_required", "tee_eat"} {
		doc := hardwareDoc()
		doc["monotonic_source"] = src
		if !qorverdict.HasHardwareEvidence(hardwareRecord(doc)) {
			t.Fatalf("well-formed witness doc (%s) not admitted", src)
		}
	}
	// Poisoned arrays and malformed docs are not admitted.
	if qorverdict.HasAnchorEvidence(anchoredRecord("anchors", []any{anchorDoc(), map[string]any{"junk": 1}})) {
		t.Fatal("poisoned anchors array admitted")
	}
	if qorverdict.HasAnchorEvidence(anchoredRecord("evidence", map[string]any{"schema": "qor.anchor.v2"})) {
		t.Fatal("incomplete anchor doc admitted")
	}
	doc := hardwareDoc()
	doc["monotonic_source"] = "rtc"
	if qorverdict.HasHardwareEvidence(hardwareRecord(doc)) {
		t.Fatal("witness doc with out-of-enum monotonic_source admitted")
	}
}

// Docs that look structured but violate the written schema never
// elevate and are not admitted: empty rails, missing required members,
// wrong enums, unknown members.
func TestMalformedDocsNeverElevate(t *testing.T) {
	bad := []map[string]any{
		// rail_a present but empty / malformed / unknown member.
		{"schema": "qor.anchor.v2", "session_root_sha256": "9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f", "anchored_epoch": "42", "rail_a": map[string]any{}},
		{"schema": "qor.anchor.v2", "session_root_sha256": "9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f", "anchored_epoch": "42", "rail_a": map[string]any{"junk": 1}},
		{"schema": "qor.anchor.v2", "session_root_sha256": "9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f", "anchored_epoch": "42", "rail_a": map[string]any{"checkpoint_texts": []any{}}},
		{"schema": "qor.anchor.v2", "session_root_sha256": "9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f", "anchored_epoch": "42", "rail_a": map[string]any{"checkpoint_texts": []any{""}}},
		// rail_b missing mba_address.
		{"schema": "qor.anchor.v2", "session_root_sha256": "9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f", "anchored_epoch": "42", "rail_b": map[string]any{"chain_id": json.Number("4691"), "epoch": "42", "block_height": "1042", "session_root_sha256": "9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f", "finality_checkpoint_sha256": "afafafafafafafafafafafafafafafafafafafafafafafafafafafafafafafaf"}},
		// top-level member outside the closed object.
		{"schema": "qor.anchor.v2", "session_root_sha256": "9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f", "anchored_epoch": "42", "rail_a": map[string]any{"checkpoint_texts": []any{"c2sp"}}, "extra": 1},
		// wrong epoch/root types.
		{"schema": "qor.anchor.v2", "session_root_sha256": "zz", "anchored_epoch": "42", "rail_a": map[string]any{"checkpoint_texts": []any{"c2sp"}}},
		{"schema": "qor.anchor.v2", "session_root_sha256": "9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f", "anchored_epoch": "x42", "rail_a": map[string]any{"checkpoint_texts": []any{"c2sp"}}},
	}
	for i, doc := range bad {
		rec := anchoredRecord("evidence", doc)
		if got := qorverdict.DeriveVerdict(rec); got != "ABSTAIN_UNCERTAIN" {
			t.Fatalf("bad anchor doc[%d] derived %s, want ABSTAIN_UNCERTAIN", i, got)
		}
		if qorverdict.HasAnchorEvidence(rec) {
			t.Fatalf("bad anchor doc[%d] admitted structurally", i)
		}
	}

	hwBad := []map[string]any{
		// monotonic_source outside the written enum.
		{"schema": "qor.witness.v1", "monotonic_source": "tpm2_nv_counter"},
		// schema tag only (missing 11 required members).
		{"schema": "qor.witness.v1", "monotonic_source": "tpm2_nv_epoch"},
		// full member set but outcome outside the enum.
		func() map[string]any { d := hardwareDoc(); d["outcome"] = "OK"; return d }(),
		// full member set plus an unknown member.
		func() map[string]any { d := hardwareDoc(); d["note"] = "x"; return d }(),
		// full member set but monotonic_source outside the enum.
		func() map[string]any { d := hardwareDoc(); d["monotonic_source"] = "rtc"; return d }(),
	}
	for i, doc := range hwBad {
		rec := hardwareRecord(doc)
		if got := qorverdict.DeriveVerdict(rec); got != "ABSTAIN_UNCERTAIN" {
			t.Fatalf("bad witness doc[%d] derived %s, want ABSTAIN_UNCERTAIN", i, got)
		}
		if qorverdict.HasHardwareEvidence(rec) {
			t.Fatalf("bad witness doc[%d] admitted structurally", i)
		}
	}
}

// One malformed element inside an anchors array poisons the whole
// evidence leg (fail closed).
func TestHasEvidenceMixedArrayFails(t *testing.T) {
	rec := anchoredRecord("anchors", []any{anchorDoc(), map[string]any{"junk": 1}})
	if got := qorverdict.DeriveVerdict(rec); got != "ABSTAIN_UNCERTAIN" {
		t.Fatalf("mixed anchors derived %s, want ABSTAIN_UNCERTAIN", got)
	}
	if qorverdict.HasAnchorEvidence(rec) {
		t.Fatal("poisoned anchors array admitted")
	}
}
