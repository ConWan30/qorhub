package cleanroom

import (
	"testing"

	"qorhub.dev/verifiers/go-cleanroom/internal/qorvec"
)

func TestConformanceV0(t *testing.T) {
	rows := loadVectorRows(t, "ideas/agent-hub-contract/vectors/conformance.v0.json")
	requireCorpusShape(t, rows, 34, []string{"id"})
	var failures []string
	for _, row := range rows {
		res, err := qorvec.EvalV0(row)
		if err != nil {
			failures = append(failures, row["id"].(string)+": eval "+err.Error())
			continue
		}
		got := qorvec.ExpectV0(row, res)
		if got.Got != "PASS" {
			failures = append(failures, row["id"].(string)+": "+got.Got+" "+got.Detail)
		}
	}
	if len(failures) > 0 {
		t.Fatalf("%d/%d rows failed:\n%s", len(failures), len(rows), joinLines(failures))
	}
	t.Logf("all %d conformance.v0 vectors agree", len(rows))
}
