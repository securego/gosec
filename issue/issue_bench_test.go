package issue_test

import (
	"io"
	"os"
	"strings"
	"testing"

	"github.com/securego/gosec/v2/issue"
)

func BenchmarkCodeSnippet(b *testing.B) {
	f, err := os.CreateTemp(b.TempDir(), "snippet-*.go")
	if err != nil {
		b.Fatal(err)
	}
	defer func() {
		if err := f.Close(); err != nil {
			b.Error(err)
		}
	}()
	if _, err := f.WriteString(strings.Repeat("\tcall(argument)\n", 110)); err != nil {
		b.Fatal(err)
	}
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
