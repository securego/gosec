package junit

import (
	"strconv"

	"github.com/securego/gosec/v2"
	"github.com/securego/gosec/v2/issue"
)

func generatePlaintext(issue *issue.Issue) string {
	cweID := "CWE"
	if issue.Cwe != nil {
		cweID = issue.Cwe.ID
	}
	return "Results:\n" +
		"[" + issue.File + ":" + issue.Line + "] - " +
		issue.What + " (Confidence: " + strconv.Itoa(int(issue.Confidence)) +
		", Severity: " + strconv.Itoa(int(issue.Severity)) +
		", CWE: " + cweID + ")\n" + "> " + issue.Code +
		"\n Autofix: " + issue.Autofix
}

// GenerateReport Convert a gosec report to a JUnit Report
func GenerateReport(data *gosec.ReportInfo) Report {
	var xmlReport Report
	suiteIndexes := make(map[string]int)

	// JUnit consumers may collapse cases with the same name in a suite.
	// Keep the file-only name when it already identifies a single finding.
	type caseKey struct{ suite, file string }
	counts := make(map[caseKey]int)
	for _, issue := range data.Issues {
		counts[caseKey{issue.What, issue.File}]++
		index, ok := suiteIndexes[issue.What]
		if !ok {
			index = len(xmlReport.Testsuites)
			suiteIndexes[issue.What] = index
			xmlReport.Testsuites = append(xmlReport.Testsuites, NewTestsuite(issue.What))
		}
		xmlReport.Testsuites[index].Tests++
	}
	for _, suite := range xmlReport.Testsuites {
		suite.Testcases = make([]*Testcase, 0, suite.Tests)
	}

	for _, issue := range data.Issues {
		suite := xmlReport.Testsuites[suiteIndexes[issue.What]]
		name := issue.File
		if counts[caseKey{issue.What, issue.File}] > 1 {
			name += ":" + issue.Line + ":" + issue.Col
		}
		testcase := NewTestcase(name, nil)
		if issue.NoSec {
			testcase.Skipped = &Skipped{Message: "Ignored by gosec", Text: issue.FileLocation()}
		} else {
			testcase.Failure = NewFailure("Found 1 vulnerability. See stacktrace for details.", generatePlaintext(issue))
		}
		suite.Testcases = append(suite.Testcases, testcase)
	}

	return xmlReport
}
