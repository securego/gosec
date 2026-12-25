package report

import (
	"bytes"
	"encoding/json"
	"maps"
	"testing"

	"github.com/securego/gosec/v2"
	"github.com/securego/gosec/v2/issue"
	"github.com/securego/gosec/v2/report/sarif"
)

// The expected IDs must be independent of the lookup used to build the report.
// G114 already worked before #1917. Repeat G710 to check shared SARIF rules.
var wantReportCWE = map[string]string{
	"G116": "838", "G121": "346", "G710": "601", "G114": "676",
}

func writeMixedCWEReport(t *testing.T, format string) []byte {
	t.Helper()
	var findings []*issue.Issue
	for _, rule := range []string{"G710", "G114", "G121", "G116", "G710"} {
		finding := createIssue(rule, issue.GetCweByRule(rule))
		findings = append(findings, &finding)
	}
	data := gosec.NewReportInfo(findings, &gosec.Metrics{NumFiles: 1, NumFound: len(findings)}, nil)
	var buf bytes.Buffer
	if err := CreateReport(&buf, format, false, nil, data); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func checkCWECounts(t *testing.T, got map[string]int) {
	t.Helper()
	want := map[string]int{"G710": 2, "G114": 1, "G121": 1, "G116": 1}
	if !maps.Equal(got, want) {
		t.Errorf("finding counts = %v, want %v", got, want)
	}
}

func TestJSONPreservesCWEMappings(t *testing.T) {
	var report struct {
		Issues []struct {
			RuleID string `json:"rule_id"`
			CWE    struct{ ID, URL string }
		}
	}
	if err := json.Unmarshal(writeMixedCWEReport(t, "json"), &report); err != nil {
		t.Fatal(err)
	}
	counts := map[string]int{}
	for _, finding := range report.Issues {
		counts[finding.RuleID]++
		id := wantReportCWE[finding.RuleID]
		if finding.CWE.ID != id || finding.CWE.URL != "https://cwe.mitre.org/data/definitions/"+id+".html" {
			t.Errorf("%s: got %+v, want CWE-%s and its URL", finding.RuleID, finding.CWE, id)
		}
	}
	checkCWECounts(t, counts)
}

func TestSARIFPreservesCWEMappings(t *testing.T) {
	var report sarif.Report
	if err := json.Unmarshal(writeMixedCWEReport(t, "sarif"), &report); err != nil {
		t.Fatal(err)
	}
	if len(report.Runs) != 1 || report.Runs[0] == nil {
		t.Fatal("expected 1 SARIF run")
	}
	run := report.Runs[0]
	if run.Tool == nil || run.Tool.Driver == nil || len(run.Taxonomies) != 1 || run.Taxonomies[0] == nil {
		t.Fatal("missing driver or CWE taxonomy")
	}
	rules := run.Tool.Driver.Rules
	if len(rules) != len(wantReportCWE) {
		t.Fatalf("got %d distinct rules, want %d", len(rules), len(wantReportCWE))
	}
	taxa := map[string]int{}
	for _, taxon := range run.Taxonomies[0].Taxa {
		if taxon == nil {
			t.Fatal("missing taxonomy entry")
		}
		taxa[taxon.ID]++
	}
	counts := map[string]int{}
	for _, result := range run.Results {
		if result == nil {
			t.Fatal("missing SARIF result")
		}
		counts[result.RuleID]++
		n := result.RuleIndex
		if n < 0 || n >= len(rules) || rules[n] == nil || rules[n].ID != result.RuleID {
			t.Fatalf("%s: wrong rule index %d", result.RuleID, n)
		}
		id := wantReportCWE[result.RuleID]
		links := rules[n].Relationships
		if len(links) != 1 || links[0] == nil || links[0].Target == nil || links[0].Target.ID != id || taxa[id] != 1 {
			t.Errorf("%s: expected a link to CWE-%s and 1 matching taxonomy entry", result.RuleID, id)
		}
	}
	checkCWECounts(t, counts)
}
