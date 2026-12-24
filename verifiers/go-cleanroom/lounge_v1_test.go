package cleanroom

import (
	"testing"

	"qorhub.dev/verifiers/go-cleanroom/internal/qorvec"
)

func TestLoungeA2AV1(t *testing.T) {
	rows := loadVectorRows(t, "docs/specs/v2/vectors/lounge_a2a_v1_vectors.json")
	requireCorpusShape(t, rows, 67, []string{"name"})
	var failures []string
	for _, row := range rows {
		got := qorvec.EvalLounge(row)
		var want string
		switch e := row["expect"].(type) {
		case string:
			want = e
		default:
			want = "PASS"
		}
		if got.Got != want {
			failures = append(failures, row["name"].(string)+": got "+got.Got+" want "+want+" "+got.Detail)
		}
	}
	if len(failures) > 0 {
		t.Fatalf("%d/%d rows failed:\n%s", len(failures), len(rows), joinLines(failures))
	}
	t.Logf("all %d lounge vectors agree", len(rows))
}
