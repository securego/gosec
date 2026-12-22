package main

import (
	"testing"

	"github.com/securego/gosec/v2/issue"
)

func BenchmarkFilterIssues(b *testing.B) {
	issues := make([]*issue.Issue, 1000)
	for i := range issues {
		issues[i] = &issue.Issue{Severity: issue.Low, Confidence: issue.High}
	}
	issues[0].Severity = issue.High
	for _, severity := range []issue.Score{issue.Low, issue.High} {
		b.Run(severity.String(), func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				filterIssues(issues, severity, issue.Low)
			}
		})
	}
}
