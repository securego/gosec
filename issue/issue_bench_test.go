package issue_test

import (
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/securego/gosec/v2/issue"
)

func BenchmarkCodeSnippet(b *testing.B) {
	path := filepath.Join(b.TempDir(), "snippet.go")
	if err := os.WriteFile(path, []byte(strings.Repeat("\tcall(argument)\n", 110)), 0o600); err != nil {
		b.Fatal(err)
	}
	f, err := os.Open(path)
	if err != nil {
		b.Fatal(err)
	}
	defer f.Close()
	b.ReportAllocs()
	for b.Loop() {
		if _, err := f.Seek(0, io.SeekStart); err != nil {
			b.Fatal(err)
		}
		if _, err := issue.CodeSnippet(f, 100, 105); err != nil {
			b.Fatal(err)
		}
	}
}
