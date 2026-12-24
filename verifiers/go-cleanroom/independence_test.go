package cleanroom

import (
	"testing"

	"qorhub.dev/verifiers/go-cleanroom/internal/qorvec"
)

// These tests pin the verdict-independence rule: the evaluator's
// outcome for a row is a pure function of that row's evidence, so
// renaming the vector or rewriting its expected outcome cannot change
// the computed verdict.

func cloneRow(t *testing.T, row map[string]any) map[string]any {
	t.Helper()
	out := map[string]any{}
	for k, v := range row {
		out[k] = v
	}
	return out
}

func v2Row(t *testing.T, rows []map[string]any, name string) map[string]any {
	t.Helper()
	for _, row := range rows {
		if row["name"] == name {
			return row
		}
	}
	t.Fatalf("row %q not in corpus", name)
	return nil
}

// The same verdict record must derive the same outcome under any vector
// name and any expected verdict.
func TestVerdictDerivationIndependent(t *testing.T) {
	rows := loadVectorRows(t, "docs/specs/v2/vectors/conformance.v2.json")
	byName := map[string]map[string]any{}
	for _, row := range rows {
		byName[row["name"].(string)] = row
	}

	anchored := v2Row(t, rows, "inflated_anchored_claim_rejected")
	unanchored := v2Row(t, rows, "unanchored_valid_chain_no_inflation")

	cases := []struct {
		row     map[string]any
		rename  string
		expect  string
		derived string
	}{
		{anchored, "inflated_anchored_claim_rejected", "ABSTAIN_UNCERTAIN", "ABSTAIN_UNCERTAIN"},
		// Same record, renamed: still ABSTAIN_UNCERTAIN.
		{anchored, "renamed_to_unanchored", "CRYPTOGRAPHIC_CHAIN_VALID_UNANCHORED", "ABSTAIN_UNCERTAIN"},
		// Same record, expected outcome swapped: still ABSTAIN_UNCERTAIN.
		{anchored, "inflated_anchored_claim_rejected", "VERIFIED_ANCHORED_PQ", "ABSTAIN_UNCERTAIN"},
		{unanchored, "unanchored_valid_chain_no_inflation", "CRYPTOGRAPHIC_CHAIN_VALID_UNANCHORED", "CRYPTOGRAPHIC_CHAIN_VALID_UNANCHORED"},
		// The unanchored record must never echo an anchored claim just
		// because the vector was renamed.
		{unanchored, "renamed_to_inflated", "ABSTAIN_UNCERTAIN", "CRYPTOGRAPHIC_CHAIN_VALID_UNANCHORED"},
	}
	for i, c := range cases {
		row := cloneRow(t, c.row)
		row["name"] = c.rename
		row["expect"] = map[string]any{"kernel_verdict": c.expect}
		if got := qorvec.EvalV2(row, byName).Got; got != c.derived {
			t.Fatalf("case %d: derived %s, want %s (name=%q expect=%s)",
				i, got, c.derived, c.rename, c.expect)
		}
	}
}

// A KEL row's outcome must not depend on its name or on the
// kernel_verdict the fixture claims.
func TestKELDerivationIndependent(t *testing.T) {
	rows := loadVectorRows(t, "docs/specs/v2/vectors/conformance.v2.json")
	byName := map[string]map[string]any{}
	for _, row := range rows {
		byName[row["name"].(string)] = row
	}

	gap := v2Row(t, rows, "kel_seq_gap")
	inception := v2Row(t, rows, "kel_inception_valid")

	// The seq-gap event fails on evidence even when renamed and even
	// when the fixture claims PASS.
	for i, expect := range []string{"FAIL_KEL_DUPLICITY", "PASS"} {
		row := cloneRow(t, gap)
		row["name"] = "renamed_seq_gap"
		row["expect"] = map[string]any{"kernel_verdict": expect}
		if got := qorvec.EvalV2(row, byName).Got; got != "FAIL_KEL_DUPLICITY" {
			t.Fatalf("gap case %d: derived %s, want FAIL_KEL_DUPLICITY", i, got)
		}
	}

	// The honest inception passes under a hostile name and a hostile
	// expectation alike.
	for i, expect := range []string{"PASS", "FAIL_KEL_DUPLICITY"} {
		row := cloneRow(t, inception)
		row["name"] = "renamed_inception"
		row["expect"] = map[string]any{"kernel_verdict": expect}
		if got := qorvec.EvalV2(row, byName).Got; got != "PASS" {
			t.Fatalf("inception case %d: derived %s, want PASS", i, got)
		}
	}
}
