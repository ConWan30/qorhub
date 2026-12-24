package cleanroom

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"qorhub.dev/verifiers/go-cleanroom/internal/qorvec"
)

// loadVectorRows decodes a vector file with UseNumber so integer
// literals survive untouched into the strict-JCS gate.
func loadVectorRows(t *testing.T, rel string) []map[string]any {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "..", rel))
	if err != nil {
		t.Fatalf("read %s: %v", rel, err)
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	var doc struct {
		Vectors []map[string]any `json:"vectors"`
	}
	if err := dec.Decode(&doc); err != nil {
		t.Fatalf("decode %s: %v", rel, err)
	}
	return doc.Vectors
}

func TestConformanceV2(t *testing.T) {
	rows := loadVectorRows(t, "docs/specs/v2/vectors/conformance.v2.json")
	requireCorpusShape(t, rows, 112, []string{"name", "id"})
	byName := map[string]map[string]any{}
	for _, row := range rows {
		byName[row["name"].(string)] = row
	}
	var failures []string
	for _, row := range rows {
		got := qorvec.EvalV2(row, byName)
		expect := row["expect"].(map[string]any)
		want, _ := expect["kernel_verdict"].(string)
		if want == "" {
			// Value-equality rows: PASS means every expect field matched.
			want = "PASS"
		}
		if got.Got != want {
			failures = append(failures, row["name"].(string)+": got "+got.Got+" want "+want+" "+got.Detail)
		}
	}
	if len(failures) > 0 {
		t.Fatalf("%d/%d rows failed:\n%s", len(failures), len(rows), joinLines(failures))
	}
	t.Logf("all %d conformance.v2 vectors agree", len(rows))
}

func joinLines(lines []string) string {
	out := ""
	for i, l := range lines {
		if i > 0 {
			out += "\n"
		}
		out += "  " + l
	}
	return out
}

// requireCorpusShape enforces the frozen corpus contract in tests via
// the shared qorvec.CheckCorpusShape validator (same rule the CLI runs).
func requireCorpusShape(t *testing.T, rows []map[string]any, count int, required []string) {
	t.Helper()
	if err := qorvec.CheckCorpusShape(rows, count, required); err != nil {
		t.Fatalf("corpus shape: %v", err)
	}
}
