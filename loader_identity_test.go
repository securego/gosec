package gosec

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLoadPreservesModulePackageIdentity(t *testing.T) {
	t.Setenv("GOWORK", "off")
	t.Setenv("GO111MODULE", "on")
	root := t.TempDir()
	pkgDir := filepath.Join(root, "pkg")
	if err := os.Mkdir(pkgDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "go.mod"), []byte("module example.com/loaderfixture\n\ngo 1.21\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(pkgDir, "p.go"), []byte("package pkg\n\ntype Value struct{}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	analyzer := NewAnalyzer(nil, false, false, false, 1, nil)
	pkgs, err := analyzer.load(pkgDir, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(pkgs) != 1 {
		t.Fatalf("got %d packages, want one", len(pkgs))
	}
	if len(pkgs[0].Errors) != 0 {
		t.Fatalf("package errors: %v", pkgs[0].Errors)
	}
	const want = "example.com/loaderfixture/pkg"
	if pkgs[0].PkgPath != want || pkgs[0].Types == nil || pkgs[0].Types.Path() != want {
		t.Fatalf("module identity = %q, want %q", pkgs[0].PkgPath, want)
	}
}

func TestLoadBatch(t *testing.T) {
	t.Setenv("GOWORK", "off")
	root := t.TempDir()
	for name, src := range map[string]string{
		"go.mod":          "module example.com/batch\n\ngo 1.26\n",
		"a/a.go":          "//go:build custom\n\npackage a\ntype Value int\n",
		"b/b.go":          "package b\nimport \"example.com/batch/a\"\nvar V a.Value\n",
		"broken/p.go":     "package broken\nvar X = undefined\n",
		"nested/go.mod":   "module example.com/nested\n\ngo 1.26\n",
		"nested/n.go":     "package nested\n",
		"nested/sub/s.go": "package sub\n",
	} {
		path := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(src), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	a, b := filepath.Join(root, "a"), filepath.Join(root, "b")
	broken := filepath.Join(root, "broken")
	tags := []string{"custom"}
	analyzer := NewAnalyzer(NewConfig(), false, false, false, 2, nil)
	batch := analyzer.loadBatch([]string{b, broken, a}, tags)
	if len(batch[a]) != 1 || len(batch[b]) != 1 || batch[broken] != nil {
		t.Fatalf("unexpected batch: %v", batch)
	}
	if batch[b][0].Imports["example.com/batch/a"] != batch[a][0] {
		t.Fatal("dependency was not shared")
	}
	for _, paths := range [][]string{{a, a}, {a, filepath.Join(root, "nested")}} {
		if analyzer.loadBatch(paths, tags) != nil {
			t.Fatalf("expected individual loads for %v", paths)
		}
	}
	nested := filepath.Join(root, "nested")
	sub := filepath.Join(nested, "sub")
	mixed := analyzer.loadBatch([]string{b, nested, broken, a, sub}, tags)
	if len(mixed[a]) != 1 || len(mixed[b]) != 1 || len(mixed[nested]) != 1 || len(mixed[sub]) != 1 || mixed[broken] != nil {
		t.Fatalf("unexpected mixed module batch: %v", mixed)
	}
	if mixed[b][0].Imports["example.com/batch/a"] != mixed[a][0] || mixed[sub][0].PkgPath != "example.com/nested/sub" {
		t.Fatal("mixed batch lost dependency sharing or nested module identity")
	}
	if err := analyzer.Process(tags, b, broken, a); err != nil {
		t.Fatal(err)
	}
	_, metrics, errs := analyzer.Report()
	if metrics.NumFiles != 3 || len(errs) == 0 {
		t.Fatalf("files=%d errors=%v", metrics.NumFiles, errs)
	}
}
