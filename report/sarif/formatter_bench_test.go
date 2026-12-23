package sarif_test

import (
	"strconv"
	"testing"

	"github.com/securego/gosec/v2"
	"github.com/securego/gosec/v2/issue"
	"github.com/securego/gosec/v2/report/sarif"
)

func BenchmarkGenerateReport(b *testing.B) {
	for _, n := range []int{1, 1000} {
		b.Run(strconv.Itoa(n), func(b *testing.B) {
			rules := []string{"G304", "G101", "G204"}
			data := &gosec.ReportInfo{Issues: make([]*issue.Issue, n)}
			for i := range data.Issues {
				id := rules[i%len(rules)]
				data.Issues[i] = &issue.Issue{
					RuleID: id, Cwe: issue.GetCweByRule(id), What: "example finding",
					File: "/src/main.go", Line: "101-102", Col: "2",
					Code: "100: func main() {\n101: f(\n102: arg)\n103: }\n",
				}
			}
			b.ReportAllocs()
			for b.Loop() {
				if _, err := sarif.GenerateReport([]string{"/src"}, data); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
