package sonar_test

import (
	"testing"

	"github.com/securego/gosec/v2"
	"github.com/securego/gosec/v2/issue"
	"github.com/securego/gosec/v2/report/sonar"
)

func BenchmarkGenerateReport(b *testing.B) {
	data := &gosec.ReportInfo{Issues: make([]*issue.Issue, 1000)}
	for i := range data.Issues {
		data.Issues[i] = &issue.Issue{RuleID: "G101", File: "/src/main.go", Line: "101", What: "example finding"}
	}
	for _, root := range []string{"/src", "/other"} {
		b.Run(root, func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				if _, err := sonar.GenerateReport([]string{root}, data); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
