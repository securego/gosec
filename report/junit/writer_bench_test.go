package junit_test

import (
	"io"
	"testing"

	"github.com/securego/gosec/v2"
	"github.com/securego/gosec/v2/issue"
	"github.com/securego/gosec/v2/report/junit"
)

func BenchmarkWriteReport(b *testing.B) {
	data := &gosec.ReportInfo{Issues: make([]*issue.Issue, 1000)}
	for i := range data.Issues {
		data.Issues[i] = &issue.Issue{File: "main.go", Line: "101", Col: "2", What: "example finding"}
	}
	b.ReportAllocs()
	for b.Loop() {
		if err := junit.WriteReport(io.Discard, data); err != nil {
			b.Fatal(err)
		}
	}
}
