package junit_test

import (
	"bytes"
	"encoding/xml"
	"errors"
	"io"
	"testing"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	"github.com/securego/gosec/v2"
	"github.com/securego/gosec/v2/issue"
	"github.com/securego/gosec/v2/report/junit"
)

func TestJUnit(t *testing.T) {
	RegisterFailHandler(Fail)
	RunSpecs(t, "JUnit Writer Suite")
}

func TestWriteReportErrors(t *testing.T) {
	for _, limit := range []int{0, len(xml.Header)} {
		w := &limitedWriter{remaining: limit}
		if err := junit.WriteReport(w, &gosec.ReportInfo{}); !errors.Is(err, io.ErrShortWrite) {
			t.Fatalf("limit %d: got %v, want io.ErrShortWrite", limit, err)
		}
	}
}

type limitedWriter struct{ remaining int }

func (w *limitedWriter) Write(p []byte) (int, error) {
	if len(p) > w.remaining {
		return w.remaining, io.ErrShortWrite
	}
	w.remaining -= len(p)
	return len(p), nil
}

var _ = Describe("JUnit Writer", func() {
	Context("when writing JUnit XML reports", func() {
		It("should write issues in JUnit XML format", func() {
			data := &gosec.ReportInfo{
				Errors: map[string][]gosec.Error{},
				Issues: []*issue.Issue{
					{
						File:       "/home/src/project/test.go",
						Line:       "1",
						Col:        "5",
						RuleID:     "G101",
						What:       "Hardcoded credentials",
						Confidence: issue.High,
						Severity:   issue.Medium,
						Code:       "password := \"secret\"",
						Cwe:        issue.GetCweByRule("G101"),
					},
				},
				Stats: &gosec.Metrics{
					NumFiles: 1,
					NumLines: 100,
					NumNosec: 0,
					NumFound: 1,
				},
			}

			buf := new(bytes.Buffer)
			err := junit.WriteReport(buf, data)
			Expect(err).ShouldNot(HaveOccurred())

			result := buf.String()
			Expect(result).To(ContainSubstring("<?xml"))
			Expect(result).To(ContainSubstring("<testsuites"))
			Expect(result).To(ContainSubstring("</testsuites>"))
			Expect(result).To(ContainSubstring("/home/src/project/test.go"))
		})

		It("should handle empty issues", func() {
			data := &gosec.ReportInfo{
				Errors: map[string][]gosec.Error{},
				Issues: []*issue.Issue{},
				Stats:  &gosec.Metrics{},
			}

			buf := new(bytes.Buffer)
			err := junit.WriteReport(buf, data)
			Expect(err).ShouldNot(HaveOccurred())

			result := buf.String()
			Expect(result).To(ContainSubstring("<testsuites"))
		})

		It("should produce valid XML", func() {
			data := &gosec.ReportInfo{
				Errors: map[string][]gosec.Error{},
				Issues: []*issue.Issue{
					{
						File:       "/test.go",
						Line:       "1",
						Col:        "1",
						RuleID:     "G101",
						What:       "Issue",
						Confidence: issue.High,
						Severity:   issue.High,
						Code:       "code",
						Cwe:        issue.GetCweByRule("G101"),
					},
				},
				Stats: &gosec.Metrics{},
			}

			buf := new(bytes.Buffer)
			err := junit.WriteReport(buf, data)
			Expect(err).ShouldNot(HaveOccurred())

			type TestSuites struct {
				XMLName xml.Name `xml:"testsuites"`
			}
			var result TestSuites
			err = xml.Unmarshal(buf.Bytes(), &result)
			Expect(err).ShouldNot(HaveOccurred())
		})

		It("should include test and testsuite elements", func() {
			data := &gosec.ReportInfo{
				Errors: map[string][]gosec.Error{},
				Issues: []*issue.Issue{
					{
						File:       "/test.go",
						Line:       "10",
						Col:        "1",
						RuleID:     "G101",
						What:       "Issue 1",
						Confidence: issue.High,
						Severity:   issue.High,
						Code:       "code1",
						Cwe:        issue.GetCweByRule("G101"),
					},
					{
						File:       "/test.go",
						Line:       "20",
						Col:        "2",
						RuleID:     "G102",
						What:       "Issue 2",
						Confidence: issue.Medium,
						Severity:   issue.Low,
						Code:       "code2",
						Cwe:        issue.GetCweByRule("G102"),
					},
				},
				Stats: &gosec.Metrics{},
			}

			buf := new(bytes.Buffer)
			err := junit.WriteReport(buf, data)
			Expect(err).ShouldNot(HaveOccurred())

			result := buf.String()
			Expect(result).To(ContainSubstring("<testsuite"))
			Expect(result).To(ContainSubstring("<testcase"))
			Expect(result).To(ContainSubstring("</testcase>"))
			Expect(result).To(ContainSubstring("</testsuite>"))
		})

		It("should handle special characters in issue details", func() {
			data := &gosec.ReportInfo{
				Errors: map[string][]gosec.Error{},
				Issues: []*issue.Issue{
					{
						File:       "/a&b<c>.go",
						Line:       "1",
						Col:        "1",
						RuleID:     "G101",
						What:       "Test & <issue>",
						Confidence: issue.High,
						Severity:   issue.High,
						Code:       "x := \"a & b < c\"",
						Cwe:        issue.GetCweByRule("G101"),
					},
				},
				Stats: &gosec.Metrics{},
			}

			buf := new(bytes.Buffer)
			err := junit.WriteReport(buf, data)
			Expect(err).ShouldNot(HaveOccurred())

			type testcase struct {
				Name    string `xml:"name,attr"`
				Failure string `xml:"failure"`
			}
			type testsuite struct {
				Testcases []testcase `xml:"testcase"`
			}
			type testsuites struct {
				XMLName    xml.Name    `xml:"testsuites"`
				Testsuites []testsuite `xml:"testsuite"`
			}
			var result testsuites
			err = xml.Unmarshal(buf.Bytes(), &result)
			Expect(err).ShouldNot(HaveOccurred())

			Expect(result.Testsuites).To(HaveLen(1))
			Expect(result.Testsuites[0].Testcases).To(HaveLen(1))
			tc := result.Testsuites[0].Testcases[0]
			Expect(tc.Name).To(Equal("/a&b<c>.go"))
			// The decoded failure body must contain the original characters
			// exactly once, which proves it is neither raw nor double escaped.
			Expect(tc.Failure).To(ContainSubstring("[/a&b<c>.go:1]"))
			Expect(tc.Failure).To(ContainSubstring("Test & <issue>"))
			Expect(tc.Failure).To(ContainSubstring("> x := \"a & b < c\""))
			Expect(tc.Failure).ShouldNot(ContainSubstring("&amp;"))
			Expect(tc.Failure).ShouldNot(ContainSubstring("&#34;"))
		})

		It("marks only ignored findings as skipped", func() {
			const file = "α & <file> \"one\"\n.go"
			data := &gosec.ReportInfo{Issues: []*issue.Issue{
				{File: file, Line: "10", Col: "2", What: "First check", NoSec: true},
				{File: file, Line: "10", Col: "9", What: "First check", Code: "active"},
				{File: file, Line: "20", Col: "1", What: "Second check", NoSec: true},
			}}

			var buf bytes.Buffer
			Expect(junit.WriteReport(&buf, data)).To(Succeed())
			type outcome struct {
				XMLName xml.Name
				Message string `xml:"message,attr"`
				Text    string `xml:",chardata"`
			}
			type testcase struct {
				Name     string    `xml:"name,attr"`
				Outcomes []outcome `xml:",any"`
			}
			var report struct {
				Suites []struct {
					Name  string     `xml:"name,attr"`
					Tests int        `xml:"tests,attr"`
					Cases []testcase `xml:"testcase"`
				} `xml:"testsuite"`
			}
			Expect(xml.Unmarshal(buf.Bytes(), &report)).To(Succeed())
			Expect(report.Suites).To(HaveLen(2))
			checkSkipped := func(tc testcase, name, location string) {
				GinkgoHelper()
				Expect(tc.Name).To(Equal(name))
				Expect(tc.Outcomes).To(HaveLen(1))
				Expect(tc.Outcomes[0].XMLName.Local).To(Equal("skipped"))
				Expect(tc.Outcomes[0].Message).NotTo(BeEmpty())
				Expect(tc.Outcomes[0].Text).To(Equal(location))
			}
			first, second := report.Suites[0], report.Suites[1]
			Expect(first.Name).To(Equal("First check"))
			Expect(first.Tests).To(Equal(2))
			Expect(first.Cases).To(HaveLen(2))
			checkSkipped(first.Cases[0], file+":10:2", file+":10")
			Expect(first.Cases[1].Name).To(Equal(file + ":10:9"))
			Expect(first.Cases[1].Outcomes).To(HaveLen(1))
			Expect(first.Cases[1].Outcomes[0].XMLName.Local).To(Equal("failure"))
			Expect(first.Cases[1].Outcomes[0].Text).To(ContainSubstring("> active"))
			Expect(second.Name).To(Equal("Second check"))
			Expect(second.Tests).To(Equal(1))
			Expect(second.Cases).To(HaveLen(1))
			checkSkipped(second.Cases[0], file, file+":20")
		})

		It("distinguishes repeated findings in one file without renaming unique cases", func() {
			data := &gosec.ReportInfo{Issues: []*issue.Issue{
				{File: "x.go", Line: "10", Col: "2", RuleID: "G101", What: "First check"},
				{File: "y.go", Line: "12", Col: "1", RuleID: "G101", What: "First check"},
				{File: "x.go", Line: "10", Col: "9", RuleID: "G101", What: "First check"},
				{File: "x.go", Line: "20", Col: "2", RuleID: "G101", What: "First check"},
				{File: "x.go", Line: "30", Col: "1", RuleID: "G102", What: "Second check"},
			}}

			var buf bytes.Buffer
			Expect(junit.WriteReport(&buf, data)).To(Succeed())
			var report junit.Report
			Expect(xml.Unmarshal(buf.Bytes(), &report)).To(Succeed())

			Expect(report.Testsuites).To(HaveLen(2))
			Expect(report.Testsuites[0].Tests).To(Equal(4))
			Expect(report.Testsuites[1].Tests).To(Equal(1))
			Expect(report.Testsuites[0].Testcases).To(HaveExactElements(
				HaveField("Name", "x.go:10:2"),
				HaveField("Name", "y.go"),
				HaveField("Name", "x.go:10:9"),
				HaveField("Name", "x.go:20:2"),
			))
			Expect(report.Testsuites[1].Testcases).To(HaveExactElements(HaveField("Name", "x.go")))
		})

		It("should handle multiple issues from different files", func() {
			data := &gosec.ReportInfo{
				Errors: map[string][]gosec.Error{},
				Issues: []*issue.Issue{
					{
						File:       "/file1.go",
						Line:       "10",
						Col:        "1",
						RuleID:     "G101",
						What:       "Issue in file1",
						Confidence: issue.High,
						Severity:   issue.High,
						Code:       "code1",
						Cwe:        issue.GetCweByRule("G101"),
					},
					{
						File:       "/file2.go",
						Line:       "20",
						Col:        "2",
						RuleID:     "G102",
						What:       "Issue in file2",
						Confidence: issue.Medium,
						Severity:   issue.Low,
						Code:       "code2",
						Cwe:        issue.GetCweByRule("G102"),
					},
				},
				Stats: &gosec.Metrics{},
			}

			buf := new(bytes.Buffer)
			err := junit.WriteReport(buf, data)
			Expect(err).ShouldNot(HaveOccurred())

			result := buf.String()
			Expect(result).To(ContainSubstring("/file1.go"))
			Expect(result).To(ContainSubstring("/file2.go"))
			Expect(result).To(ContainSubstring("Issue in file1"))
			Expect(result).To(ContainSubstring("Issue in file2"))
		})

		It("should include severity information in output", func() {
			data := &gosec.ReportInfo{
				Errors: map[string][]gosec.Error{},
				Issues: []*issue.Issue{
					{
						File:       "/test.go",
						Line:       "1",
						Col:        "1",
						RuleID:     "G101",
						What:       "Issue",
						Confidence: issue.High,
						Severity:   issue.High,
						Code:       "code",
						Cwe:        issue.GetCweByRule("G101"),
					},
				},
				Stats: &gosec.Metrics{},
			}

			buf := new(bytes.Buffer)
			err := junit.WriteReport(buf, data)
			Expect(err).ShouldNot(HaveOccurred())

			result := buf.String()
			Expect(result).To(ContainSubstring("Severity:"))
			Expect(result).To(ContainSubstring("Confidence:"))
		})
	})
})
