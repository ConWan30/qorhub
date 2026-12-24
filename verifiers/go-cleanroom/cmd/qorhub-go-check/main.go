// qorhub-go-check runs the independent Go clean-room verifier over the
// committed QorHub v2 conformance vector files and prints a per-suite
// verdict-parity summary. It performs no network I/O.
//
// Usage:
//
//	qorhub-go-check [--repo-root DIR]
//
// Exit 0 when every row in every suite agrees; exit 1 otherwise.
package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"

	"qorhub.dev/verifiers/go-cleanroom/internal/qorvec"
)

type suite struct {
	name string
	rel  string
	// wantCount is the frozen corpus size; requiredFields lists the
	// per-corpus label members that must be present, non-empty, and
	// unique on every row.
	wantCount      int
	requiredFields []string
	run            func(row map[string]any, byName map[string]map[string]any) (string, string)
}

func loadRows(repoRoot, rel string) ([]map[string]any, error) {
	data, err := os.ReadFile(filepath.Join(repoRoot, rel))
	if err != nil {
		return nil, err
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	var doc struct {
		Vectors []map[string]any `json:"vectors"`
	}
	if err := dec.Decode(&doc); err != nil {
		return nil, err
	}
	return doc.Vectors, nil
}

// suites is the fixed corpus table; factored out of main so tests can
// exercise the full CLI path against temporary corpora.
func suites() []suite {
	return []suite{
		{"conformance.v2", "docs/specs/v2/vectors/conformance.v2.json", 112, []string{"name", "id"},
			func(row map[string]any, byName map[string]map[string]any) (string, string) {
				got := qorvec.EvalV2(row, byName)
				want, _ := row["expect"].(map[string]any)["kernel_verdict"].(string)
				if want == "" {
					want = "PASS"
				}
				if got.Got != want {
					return got.Got + " " + got.Detail, want
				}
				return "", want
			}},
		{"conformance.v0", "ideas/agent-hub-contract/vectors/conformance.v0.json", 34, []string{"id"},
			func(row map[string]any, _ map[string]map[string]any) (string, string) {
				res, err := qorvec.EvalV0(row)
				if err != nil {
					return "eval: " + err.Error(), "?"
				}
				got := qorvec.ExpectV0(row, res)
				if got.Got != "PASS" {
					return got.Got + " " + got.Detail, "PASS"
				}
				return "", "PASS"
			}},
		{"lounge-a2a-v1", "docs/specs/v2/vectors/lounge_a2a_v1_vectors.json", 67, []string{"name"},
			func(row map[string]any, _ map[string]map[string]any) (string, string) {
				got := qorvec.EvalLounge(row)
				want, ok := row["expect"].(string)
				if !ok {
					want = "PASS"
				}
				if got.Got != want {
					return got.Got + " " + got.Detail, want
				}
				return "", want
			}},
	}
}

func main() {
	repoRoot := flag.String("repo-root", "../..", "path to the repository root")
	flag.Parse()
	os.Exit(run(*repoRoot))
}

// run executes every suite and returns the process exit code. Corpus
// shape is enforced immediately after loading: an empty, truncated,
// overlong, unlabeled, or duplicated corpus fails closed with a
// non-zero exit before any verdict is compared.
func run(repoRoot string) int {
	totalPass, totalRows := 0, 0
	exit := 0
	for _, s := range suites() {
		rows, err := loadRows(repoRoot, s.rel)
		if err != nil {
			fmt.Printf("%s: ERROR loading %s: %v\n", s.name, s.rel, err)
			exit = 1
			continue
		}
		if err := qorvec.CheckCorpusShape(rows, s.wantCount, s.requiredFields); err != nil {
			fmt.Printf("%s: ERROR corpus shape %s: %v\n", s.name, s.rel, err)
			exit = 1
			continue
		}
		byName := map[string]map[string]any{}
		for _, row := range rows {
			if n, ok := row["name"].(string); ok {
				byName[n] = row
			}
		}
		passed := 0
		for _, row := range rows {
			fail, want := s.run(row, byName)
			label, _ := row["name"].(string)
			if label == "" {
				label, _ = row["id"].(string)
			}
			if fail != "" {
				fmt.Printf("  FAIL %s: got %s want %s\n", label, fail, want)
			} else {
				passed++
			}
		}
		fmt.Printf("%s: %d/%d vectors agree\n", s.name, passed, len(rows))
		totalPass += passed
		totalRows += len(rows)
		if passed != len(rows) {
			exit = 1
		}
	}
	fmt.Printf("qorhub-go-check: %d/%d rows parity\n", totalPass, totalRows)
	return exit
}
