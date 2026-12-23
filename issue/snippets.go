package issue

import (
	"bufio"
	"bytes"
	"go/token"
	"io"
	"log/slog"
	"os"
	"strconv"
	"strings"
	"sync"
)

// SnippetCache holds source snapshots for one analysis pass. Its zero value
// is ready for concurrent use. A nil cache uses the streaming reader.
type SnippetCache struct {
	mu    sync.Mutex
	files map[*token.File][]byte
	used  int
}

const snippetBudget = 4 << 20

// At builds a single-position SSA finding. Only the displayed location may
// use a //line directive; never open a path supplied by the scanned code.
func (c *SnippetCache) At(id, desc string, fset *token.FileSet, pos token.Pos, severity, confidence Score) *Issue {
	file := fset.File(pos)
	if file == nil {
		return &Issue{}
	}
	loc := file.Position(pos)
	if loc.Filename == "" {
		loc.Filename = file.Name()
	}
	line := int64(file.Line(pos))
	return &Issue{
		RuleID: id, What: desc, File: loc.Filename,
		Line: strconv.Itoa(loc.Line), Col: strconv.Itoa(loc.Column),
		Severity: severity, Confidence: confidence, Cwe: GetCweByRule(id),
		Code: c.snippet(file, max(1, line-SnippetOffset), line+SnippetOffset),
	}
}

func closeSnippetFile(f *os.File) {
	if err := f.Close(); err != nil {
		slog.Debug("closing snippet file", "error", err)
	}
}

func (c *SnippetCache) snapshot(file *token.File) []byte {
	if c == nil || file.Size() == 0 {
		return nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if data, ok := c.files[file]; ok {
		return data
	}
	if file.Size() > snippetBudget-c.used {
		return nil
	}
	f, err := os.Open(file.Name())
	if err != nil {
		return nil
	}
	defer closeSnippetFile(f)
	// Limit the read to the parsed size even if the file has since grown.
	data := make([]byte, file.Size())
	if _, err = io.ReadFull(f, data); err != nil {
		return nil
	}
	// Keep Scanner semantics for oversized lines and fall back if the
	// source no longer matches the parser's physical line offsets.
	lines := file.Lines()
	offset := 0
	for _, start := range lines {
		if start != offset {
			data = nil
			break
		}
		size := bytes.IndexByte(data[offset:], '\n')
		if size < 0 {
			size = len(data) - offset
		}
		if size >= bufio.MaxScanTokenSize {
			data = nil
			break
		}
		offset += size + 1
	}
	if offset < len(data) {
		data = nil
	}
	if c.files == nil {
		c.files = make(map[*token.File][]byte)
	}
	c.used += len(data)
	c.files[file] = data
	return data
}

func (c *SnippetCache) snippet(file *token.File, start, end int64) string {
	if data := c.snapshot(file); data != nil {
		// Reuse the parser's physical line index instead of scanning from byte zero.
		lines := file.Lines()
		var buf strings.Builder
		var digits [20]byte
		for n := max(start, 1); n <= end && n <= int64(len(lines)); n++ {
			limit := len(data)
			if n < int64(len(lines)) {
				limit = lines[n]
			}
			line := data[lines[n-1]:limit]
			_, line, _ = bufio.ScanLines(line, true)
			buf.Write(strconv.AppendInt(digits[:0], n, 10))
			buf.WriteString(": ")
			buf.Write(line)
			buf.WriteByte('\n')
		}
		return buf.String()
	}
	f, err := os.Open(file.Name())
	if err != nil {
		return ""
	}
	defer closeSnippetFile(f)
	code, err := CodeSnippet(f, start, end)
	if err != nil {
		return err.Error()
	}
	return code
}
