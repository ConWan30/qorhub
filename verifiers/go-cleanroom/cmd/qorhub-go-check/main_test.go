package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

// mirrorCorpus copies the committed vector files into a temporary
// repo-root layout so run() can be exercised against mutated corpora.
func mirrorCorpus(t *testing.T) string {
	t.Helper()
	repoRoot := filepath.Join("..", "..", "..", "..")
	root := t.TempDir()
	for _, s := range suites() {
		data, err := os.ReadFile(filepath.Join(repoRoot, s.rel))
		if err != nil {
			t.Fatalf("read %s: %v", s.rel, err)
		}
		dst := filepath.Join(root, s.rel)
		if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(dst, data, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

// rewriteSuite replaces one suite's vector file under root with the
// supplied row list.
func rewriteSuite(t *testing.T, root, suiteName string, rows []map[string]any) {
	t.Helper()
	for _, s := range suites() {
		if s.name != suiteName {
			continue
		}
		out, err := json.Marshal(map[string]any{"vectors": rows})
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(root, s.rel), out, 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	t.Fatalf("suite %q not found", suiteName)
}

func loadSuiteRows(t *testing.T, suiteName string) []map[string]any {
	t.Helper()
	for _, s := range suites() {
		if s.name != suiteName {
			continue
		}
		rows, err := loadRows(filepath.Join("..", "..", "..", ".."), s.rel)
		if err != nil {
			t.Fatal(err)
		}
		return rows
	}
	t.Fatalf("suite %q not found", suiteName)
	return nil
}

// The real corpus passes the full CLI path end to end.
func TestRunRealCorpus(t *testing.T) {
	if code := run(filepath.Join("..", "..", "..", "..")); code != 0 {
		t.Fatalf("run on committed corpora = %d, want 0", code)
	}
}

// An empty vectors array must fail closed: never a 0/0 parity line.
func TestRunEmptyCorpusFails(t *testing.T) {
	root := mirrorCorpus(t)
	rewriteSuite(t, root, "conformance.v2", []map[string]any{})
	if code := run(root); code == 0 {
		t.Fatal("run with empty conformance.v2 corpus returned 0, want non-zero")
	}
}

// A truncated corpus must fail closed on the exact-count check.
func TestRunTruncatedCorpusFails(t *testing.T) {
	root := mirrorCorpus(t)
	rows := loadSuiteRows(t, "conformance.v2")
	rewriteSuite(t, root, "conformance.v2", rows[:111])
	if code := run(root); code == 0 {
		t.Fatal("run with truncated conformance.v2 corpus returned 0, want non-zero")
	}
}

// A duplicated row must fail closed on the unique-label check.
func TestRunDuplicateRowFails(t *testing.T) {
	root := mirrorCorpus(t)
	rows := loadSuiteRows(t, "conformance.v2")
	dup := map[string]any{}
	for k, v := range rows[0] {
		dup[k] = v
	}
	rows[len(rows)-1] = dup
	rewriteSuite(t, root, "conformance.v2", rows)
	if code := run(root); code == 0 {
		t.Fatal("run with duplicated conformance.v2 row returned 0, want non-zero")
	}
}

// A row missing its required label must fail closed.
func TestRunMissingLabelFails(t *testing.T) {
	root := mirrorCorpus(t)
	rows := loadSuiteRows(t, "conformance.v0")
	delete(rows[3], "id")
	rewriteSuite(t, root, "conformance.v0", rows)
	if code := run(root); code == 0 {
		t.Fatal("run with id-less conformance.v0 row returned 0, want non-zero")
	}
}
