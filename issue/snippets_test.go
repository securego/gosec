package issue

import (
	"bufio"
	"go/token"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

func snippetFile(t *testing.T, src string) *token.File {
	t.Helper()
	path := filepath.Join(t.TempDir(), "source.go")
	if err := os.WriteFile(path, []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}
	f := token.NewFileSet().AddFile(path, -1, len(src))
	f.SetLinesForContent([]byte(src))
	return f
}

func TestSnippetCache(t *testing.T) {
	for _, src := range []string{"first\r\n\r\nlast", "one\ntwo\n", "first\n" + strings.Repeat("x", bufio.MaxScanTokenSize) + "\nlast", ""} {
		f := snippetFile(t, src)
		var cache SnippetCache
		for _, start := range []int64{1, 2, 3, 9} {
			want := (*SnippetCache)(nil).snippet(f, start, start+2)
			if got := cache.snippet(f, start, start+2); got != want {
				t.Fatalf("size %d, start %d: snippet differs from streaming reader", len(src), start)
			}
		}
	}
}

func TestSnippetCacheConcurrentAndBounded(t *testing.T) {
	f := snippetFile(t, "one\ntwo\nthree\n")
	var cache SnippetCache
	var wg sync.WaitGroup
	for range 12 {
		wg.Go(func() {
			if got := cache.snippet(f, 2, 2); got != "2: two\n" {
				t.Errorf("got %q", got)
			}
		})
	}
	wg.Wait()
	if cache.used != f.Size() {
		t.Fatalf("cached %d bytes, want %d", cache.used, f.Size())
	}
	if err := os.Remove(f.Name()); err != nil {
		t.Fatal(err)
	}
	if cache.snippet(f, 1, 1) != "1: one\n" {
		t.Fatal("snapshot not reused")
	}
	other := snippetFile(t, "other\n")
	cache.used = snippetBudget
	if cache.snippet(other, 1, 1) != "1: other\n" || cache.used != snippetBudget {
		t.Fatal("expected uncached fallback")
	}
}
