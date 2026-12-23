package main

import (
	"cmp"
	"slices"
	"strconv"
	"strings"

	"github.com/securego/gosec/v2/issue"
)

// handle ranges
func extractLineNumber(s string) int {
	start, _, _ := strings.Cut(s, "-")
	lineNumber, _ := strconv.Atoi(start)
	return lineNumber
}

// sortIssues sorts the issues by severity in descending order
func sortIssues(issues []*issue.Issue) {
	slices.SortFunc(issues, func(i, j *issue.Issue) int {
		if c := cmp.Compare(j.Severity, i.Severity); c != 0 {
			return c
		}
		if c := cmp.Compare(j.What, i.What); c != 0 {
			return c
		}
		if c := cmp.Compare(j.File, i.File); c != 0 {
			return c
		}
		return cmp.Compare(extractLineNumber(j.Line), extractLineNumber(i.Line))
	})
}
