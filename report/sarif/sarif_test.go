package sarif_test

import (
	"bytes"
	"regexp"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	"github.com/securego/gosec/v2"
	"github.com/securego/gosec/v2/cwe"
	"github.com/securego/gosec/v2/issue"
	"github.com/securego/gosec/v2/report/sarif"
)

var _ = Describe("Sarif Formatter", func() {
	BeforeEach(func() {
	})
	Context("when converting to Sarif issues", func() {
		It("sarif formatted report should contain the result", func() {
			buf := new(bytes.Buffer)
			reportInfo := gosec.NewReportInfo([]*issue.Issue{}, &gosec.Metrics{}, map[string][]gosec.Error{}).WithVersion("v2.7.0")
			err := sarif.WriteReport(buf, reportInfo, []string{})
			result := buf.String()
			Expect(err).ShouldNot(HaveOccurred())
			Expect(result).To(ContainSubstring("\"results\": ["))
			sarifReport, err := sarif.GenerateReport([]string{}, reportInfo)
			Expect(err).ShouldNot(HaveOccurred())
			Expect(validateSarifSchema(sarifReport)).To(Succeed())
		})

		It("sarif formatted report should contain proper autofix", func() {
			ruleID := "G101"
			cwe := issue.GetCweByRule(ruleID)
			autofixIssue := []*issue.Issue{
				{
					File:       "/home/src/project/test.go",
					Line:       "1",
					Col:        "1",
					RuleID:     ruleID,
					What:       "test",
					Confidence: issue.High,
					Severity:   issue.High,
					Code:       "1: testcode",
					Cwe:        cwe,
					Suppressions: []issue.SuppressionInfo{
						{
							Kind:          "inSource",
							Justification: "justification",
						},
					},
					Autofix: "some random autofix",
				},
			}
			reportInfo := gosec.NewReportInfo(autofixIssue, &gosec.Metrics{}, map[string][]gosec.Error{}).WithVersion("v2.7.0")
			buf := new(bytes.Buffer)
			err := sarif.WriteReport(buf, reportInfo, []string{})
			result := buf.String()
			Expect(err).ShouldNot(HaveOccurred())
			Expect(result).To(ContainSubstring("\"results\": ["))
			sarifReport, err := sarif.GenerateReport([]string{}, reportInfo)
			Expect(err).ShouldNot(HaveOccurred())
			Expect(validateSarifSchema(sarifReport)).To(Succeed())
		})

		It("uses the supplied weakness for an unknown CWE ID", func() {
			weakness := &cwe.Weakness{ID: "999999", Name: "Custom weakness", Description: "Custom description"}
			issues := []*issue.Issue{{
				File: "/home/src/project/test.go", Line: "1", Col: "1",
				RuleID: "G999", What: "Custom finding", Cwe: weakness,
			}}
			info := gosec.NewReportInfo(issues, &gosec.Metrics{}, nil).WithVersion("v2.24.0")
			report, err := sarif.GenerateReport(nil, info)
			Expect(err).NotTo(HaveOccurred())
			Expect(validateSarifSchema(report)).To(Succeed())
			run := report.Runs[0]
			Expect(run.Results).To(HaveLen(1))
			Expect(run.Taxonomies[0].Taxa).To(HaveLen(1))
			Expect(run.Taxonomies[0].Taxa[0].ID).To(Equal(weakness.ID))
			Expect(run.Taxonomies[0].Taxa[0].ShortDescription.Text).To(Equal(weakness.Name))
		})

		It("sarif formatted report should not include null relationships when CWE is missing (issue #1568)", func() {
			issueWithoutCWE := []*issue.Issue{
				{
					File:       "/home/src/project/test.go",
					Line:       "1",
					Col:        "1",
					RuleID:     "G706",
					What:       "Log injection via taint analysis",
					Confidence: issue.High,
					Severity:   issue.Low,
					Code:       "1: testcode",
					Cwe:        nil,
				},
			}

			reportInfo := gosec.NewReportInfo(issueWithoutCWE, &gosec.Metrics{}, map[string][]gosec.Error{}).WithVersion("v2.24.0")

			sarifReport, err := sarif.GenerateReport([]string{}, reportInfo)
			Expect(err).ShouldNot(HaveOccurred())
			Expect(validateSarifSchema(sarifReport)).To(Succeed())

			Expect(sarifReport.Runs[0].Tool.Driver.Rules).To(HaveLen(1))
			Expect(sarifReport.Runs[0].Tool.Driver.Rules[0].Relationships).To(BeNil())

			buf := new(bytes.Buffer)
			err = sarif.WriteReport(buf, reportInfo, []string{})
			Expect(err).ShouldNot(HaveOccurred())
			output := buf.String()
			Expect(output).NotTo(ContainSubstring(`"relationships":[null]`))
			Expect(output).NotTo(ContainSubstring(`"relationships": [null]`))
		})

		It("sarif formatted report should not include fixes when autofix is empty (issue #1482)", func() {
			ruleID := "G304"
			cwe := issue.GetCweByRule(ruleID)
			issueWithoutAutofix := []*issue.Issue{
				{
					File:       "/home/src/project/test.go",
					Line:       "10",
					Col:        "5",
					RuleID:     ruleID,
					What:       "Potential file inclusion via variable",
					Confidence: issue.High,
					Severity:   issue.High,
					Code:       "10: os.ReadFile(path)",
					Cwe:        cwe,
					Autofix:    "", // No autofix
				},
			}
			reportInfo := gosec.NewReportInfo(issueWithoutAutofix, &gosec.Metrics{}, map[string][]gosec.Error{}).WithVersion("v2.22.0")
			sarifReport, err := sarif.GenerateReport([]string{}, reportInfo)
			Expect(err).ShouldNot(HaveOccurred())
			Expect(validateSarifSchema(sarifReport)).To(Succeed())

			// Verify no fixes array when no autofix
			Expect(sarifReport.Runs[0].Results[0].Fixes).To(BeNil())

			// Verify JSON output doesn't contain null artifactChanges
			buf := new(bytes.Buffer)
			err = sarif.WriteReport(buf, reportInfo, []string{})
			Expect(err).ShouldNot(HaveOccurred())
			output := buf.String()
			Expect(output).NotTo(ContainSubstring(`"artifactChanges":null`))
		})

		It("sarif formatted report should have valid artifactChanges array when autofix exists (issue #1482)", func() {
			ruleID := "G304"
			cwe := issue.GetCweByRule(ruleID)
			issueWithAutofix := []*issue.Issue{
				{
					File:       "/home/src/project/test.go",
					Line:       "10",
					Col:        "5",
					RuleID:     ruleID,
					What:       "Potential file inclusion via variable",
					Confidence: issue.High,
					Severity:   issue.High,
					Code:       "10: os.ReadFile(path)",
					Cwe:        cwe,
					Autofix:    "Consider using os.Root to scope file access",
				},
			}
			reportInfo := gosec.NewReportInfo(issueWithAutofix, &gosec.Metrics{}, map[string][]gosec.Error{}).WithVersion("v2.22.0")
			sarifReport, err := sarif.GenerateReport([]string{}, reportInfo)
			Expect(err).ShouldNot(HaveOccurred())
			Expect(validateSarifSchema(sarifReport)).To(Succeed())

			// Verify fixes array exists with valid ArtifactChanges
			Expect(sarifReport.Runs[0].Results[0].Fixes).NotTo(BeNil())
			Expect(sarifReport.Runs[0].Results[0].Fixes).To(HaveLen(1))
			Expect(sarifReport.Runs[0].Results[0].Fixes[0].ArtifactChanges).NotTo(BeNil())
			Expect(sarifReport.Runs[0].Results[0].Fixes[0].ArtifactChanges).To(HaveLen(1))

			// Verify JSON output has artifactChanges as array, not null
			buf := new(bytes.Buffer)
			err = sarif.WriteReport(buf, reportInfo, []string{})
			Expect(err).ShouldNot(HaveOccurred())
			output := buf.String()
			Expect(output).NotTo(ContainSubstring(`"artifactChanges":null`))
			Expect(output).NotTo(ContainSubstring(`"artifactChanges": null`))
			// Should have fixes with non-null artifactChanges
			Expect(output).To(ContainSubstring(`"fixes"`))
		})

		It("sarif formatted report should contain the suppressed results", func() {
			ruleID := "G101"
			cwe := issue.GetCweByRule(ruleID)
			suppressedIssue := issue.Issue{
				File:       "/home/src/project/test.go",
				Line:       "1",
				Col:        "1",
				RuleID:     ruleID,
				What:       "test",
				Confidence: issue.High,
				Severity:   issue.High,
				Code:       "1: testcode",
				Cwe:        cwe,
				Suppressions: []issue.SuppressionInfo{
					{
						Kind:          "inSource",
						Justification: "justification",
					},
				},
			}

			reportInfo := gosec.NewReportInfo([]*issue.Issue{&suppressedIssue}, &gosec.Metrics{}, map[string][]gosec.Error{}).WithVersion("v2.7.0")
			buf := new(bytes.Buffer)
			err := sarif.WriteReport(buf, reportInfo, []string{})
			result := buf.String()
			Expect(err).ShouldNot(HaveOccurred())

			hasResults, _ := regexp.MatchString(`"results": \[(\s*){`, result)
			Expect(hasResults).To(BeTrue())

			hasSuppressions, _ := regexp.MatchString(`"suppressions": \[(\s*){`, result)
			Expect(hasSuppressions).To(BeTrue())
			sarifReport, err := sarif.GenerateReport([]string{}, reportInfo)
			Expect(err).ShouldNot(HaveOccurred())
			Expect(validateSarifSchema(sarifReport)).To(Succeed())
		})
		It("sarif formatted report should contain the formatted one line code snippet", func() {
			ruleID := "G101"
			cwe := issue.GetCweByRule(ruleID)
			code := "68: \t\t}\n69: \t\tvar data = template.HTML(v.TmplFile)\n70: \t\tisTmpl := true\n"
			expectedCode := "var data = template.HTML(v.TmplFile)"
			newissue := issue.Issue{
				File:       "/home/src/project/test.go",
				Line:       "69",
				Col:        "14",
				RuleID:     ruleID,
				What:       "test",
				Confidence: issue.High,
				Severity:   issue.High,
				Code:       code,
				Cwe:        cwe,
				Suppressions: []issue.SuppressionInfo{
					{
						Kind:          "inSource",
						Justification: "justification",
					},
				},
			}
			reportInfo := gosec.NewReportInfo([]*issue.Issue{&newissue}, &gosec.Metrics{}, map[string][]gosec.Error{}).WithVersion("v2.7.0")
			sarifReport, err := sarif.GenerateReport([]string{}, reportInfo)
			Expect(err).ShouldNot(HaveOccurred())
			Expect(sarifReport.Runs[0].Results[0].Locations[0].PhysicalLocation.Region.Snippet.Text).Should(Equal(expectedCode))
			Expect(validateSarifSchema(sarifReport)).To(Succeed())
		})
		It("sarif formatted report should contain the formatted multiple line code snippet", func() {
			ruleID := "G101"
			cwe := issue.GetCweByRule(ruleID)
			code := "68: }\n69: var data = template.HTML(v.TmplFile)\n70: isTmpl := true\n"
			expectedCode := "var data = template.HTML(v.TmplFile)\nisTmpl := true\n"
			newissue := issue.Issue{
				File:       "/home/src/project/test.go",
				Line:       "69-70",
				Col:        "14",
				RuleID:     ruleID,
				What:       "test",
				Confidence: issue.High,
				Severity:   issue.High,
				Code:       code,
				Cwe:        cwe,
				Suppressions: []issue.SuppressionInfo{
					{
						Kind:          "inSource",
						Justification: "justification",
					},
				},
			}
			reportInfo := gosec.NewReportInfo([]*issue.Issue{&newissue}, &gosec.Metrics{}, map[string][]gosec.Error{}).WithVersion("v2.7.0")
			sarifReport, err := sarif.GenerateReport([]string{}, reportInfo)
			Expect(err).ShouldNot(HaveOccurred())
			Expect(sarifReport.Runs[0].Results[0].Locations[0].PhysicalLocation.Region.Snippet.Text).Should(Equal(expectedCode))
			Expect(validateSarifSchema(sarifReport)).To(Succeed())
		})
		It("sarif formatted report should keep the rules sorted and the indexes correct", func() {
			// Rule IDs arriving in ascending order used to be inserted at the front, which
			// reversed the driver list and left most results pointing at the wrong rule.
			rules := []string{"G101", "G102", "G103", "G404"}
			issues := make([]*issue.Issue, 0, len(rules))
			for _, rule := range rules {
				cwe := issue.GetCweByRule(rule)
				newissue := issue.Issue{
					File:       "/home/src/project/test.go",
					Line:       "1",
					Col:        "1",
					RuleID:     rule,
					What:       "test",
					Confidence: issue.High,
					Severity:   issue.High,
					Cwe:        cwe,
				}
				issues = append(issues, &newissue)
			}
			reportInfo := gosec.NewReportInfo(issues, &gosec.Metrics{}, map[string][]gosec.Error{}).WithVersion("v2.7.0")

			sarifReport, err := sarif.GenerateReport([]string{}, reportInfo)
			Expect(err).ShouldNot(HaveOccurred())

			driverRuleIDs := make([]string, 0, len(sarifReport.Runs[0].Tool.Driver.Rules))
			for _, rule := range sarifReport.Runs[0].Tool.Driver.Rules {
				driverRuleIDs = append(driverRuleIDs, rule.ID)
			}
			Expect(driverRuleIDs).Should(Equal(rules))

			for _, result := range sarifReport.Runs[0].Results {
				Expect(sarifReport.Runs[0].Tool.Driver.Rules[result.RuleIndex].ID).Should(Equal(result.RuleID))
			}
			Expect(validateSarifSchema(sarifReport)).To(Succeed())
		})
		It("sarif formatted report should have proper rule index", func() {
			rules := []string{"G404", "G101", "G102", "G103"}
			dupRules := []string{"G102", "G404"}
			issues := make([]*issue.Issue, 0, len(rules)+len(dupRules))
			for _, rule := range rules {
				cwe := issue.GetCweByRule(rule)
				newissue := issue.Issue{
					File:       "/home/src/project/test.go",
					Line:       "69-70",
					Col:        "14",
					RuleID:     rule,
					What:       "test",
					Confidence: issue.High,
					Severity:   issue.High,
					Cwe:        cwe,
					Suppressions: []issue.SuppressionInfo{
						{
							Kind:          "inSource",
							Justification: "justification",
						},
					},
				}
				issues = append(issues, &newissue)

			}
			for _, rule := range dupRules {
				cwe := issue.GetCweByRule(rule)
				newissue := issue.Issue{
					File:       "/home/src/project/test.go",
					Line:       "69-70",
					Col:        "14",
					RuleID:     rule,
					What:       "another finding",
					Confidence: issue.High,
					Severity:   issue.High,
					Cwe:        cwe,
					Suppressions: []issue.SuppressionInfo{
						{
							Kind:          "inSource",
							Justification: "justification",
						},
					},
				}
				issues = append(issues, &newissue)
			}
			reportInfo := gosec.NewReportInfo(issues, &gosec.Metrics{}, map[string][]gosec.Error{}).WithVersion("v2.7.0")

			sarifReport, err := sarif.GenerateReport([]string{}, reportInfo)

			Expect(err).ShouldNot(HaveOccurred())
			run := sarifReport.Runs[0]
			Expect(run.Tool.Driver.Rules).To(HaveLen(len(rules)))
			Expect(run.Results).To(HaveLen(len(issues)))
			for i, result := range run.Results {
				Expect(result.RuleID).To(Equal(issues[i].RuleID))
				Expect(result.Message.Text).To(Equal(issues[i].What))
				rule := run.Tool.Driver.Rules[result.RuleIndex]
				Expect(rule.ID).To(Equal(result.RuleID))
				Expect(rule.ShortDescription.Text).To(Equal("test"))
			}
			Expect(validateSarifSchema(sarifReport)).To(Succeed())
		})

		It("sarif formatted report should not depend on the order of the root paths", func() {
			buildReportInfo := func(file string) *gosec.ReportInfo {
				return gosec.NewReportInfo([]*issue.Issue{
					{
						Severity:   2,
						Confidence: 0,
						RuleID:     "G101",
						What:       "test",
						File:       file,
						Code:       "1: testcode",
						Line:       "1",
						Col:        "1",
					},
				}, &gosec.Metrics{}, map[string][]gosec.Error{}).WithVersion("v2.7.0")
			}
			artifactURI := func(file string, rootPaths []string) string {
				sarifReport, err := sarif.GenerateReport(rootPaths, buildReportInfo(file))
				Expect(err).ShouldNot(HaveOccurred())
				return sarifReport.Runs[0].Results[0].Locations[0].PhysicalLocation.ArtifactLocation.URI
			}

			// Nested root paths: the most specific one must win, whatever the order.
			nested := "/home/src/project/sub/test.go"
			Expect(artifactURI(nested, []string{"/home/src/project", "/home/src/project/sub"})).To(Equal("test.go"))
			Expect(artifactURI(nested, []string{"/home/src/project/sub", "/home/src/project"})).To(Equal("test.go"))

			// Sibling root paths sharing a textual prefix must not match each other.
			sibling := "/home/src/project2/test.go"
			Expect(artifactURI(sibling, []string{"/home/src/project", "/home/src/project2"})).To(Equal("test.go"))
			Expect(artifactURI(sibling, []string{"/home/src/project2", "/home/src/project"})).To(Equal("test.go"))
		})

		It("sarif formatted report should normalize Windows path separators", func() {
			buildReportInfo := func(file string) *gosec.ReportInfo {
				return gosec.NewReportInfo([]*issue.Issue{
					{
						Severity:   2,
						Confidence: 0,
						RuleID:     "G101",
						What:       "test",
						File:       file,
						Code:       "1: testcode",
						Line:       "1",
						Col:        "1",
					},
				}, &gosec.Metrics{}, map[string][]gosec.Error{}).WithVersion("v2.7.0")
			}
			artifactURI := func(file string, rootPaths []string) string {
				sarifReport, err := sarif.GenerateReport(rootPaths, buildReportInfo(file))
				Expect(err).ShouldNot(HaveOccurred())
				return sarifReport.Runs[0].Results[0].Locations[0].PhysicalLocation.ArtifactLocation.URI
			}

			Expect(artifactURI(`C:\src\project\sub\test.go`, []string{`C:\src\project`})).To(Equal("sub/test.go"))
			Expect(artifactURI(`C:\src\project\sub\test.go`, []string{`C:\src\project\`, `C:\src\project\sub\`})).To(Equal("test.go"))
			Expect(artifactURI(`C:\src\project2\test.go`, []string{`C:\src\project`, `C:\src\project2`})).To(Equal("test.go"))
			Expect(artifactURI(`C:\test.go`, []string{`C:\`})).To(Equal("test.go"))
		})
	})
})
