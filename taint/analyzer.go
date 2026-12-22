package taint

import (
	"fmt"

	"golang.org/x/tools/go/analysis"
	"golang.org/x/tools/go/analysis/passes/buildssa"

	"github.com/securego/gosec/v2/internal/ssautil"
	"github.com/securego/gosec/v2/issue"
)

// RuleInfo holds metadata about a taint analysis rule.
type RuleInfo struct {
	ID          string
	Description string
	Severity    string
	CWE         string
}

// issueText builds the message for a taint finding, naming the sink so that
// two findings of one rule at different sinks do not share a message. The
// description alone is byte-identical for every finding a rule produces.
func issueText(description string, sink Sink) string {
	return description + ": " + formatSinkKey(sink)
}

// sinkID is the comparable identity of a sink, for use as a map key. Sink
// itself holds a []int and so cannot be one.
type sinkID struct {
	pkg, receiver, method string
	pointer               bool
}

func newSinkID(sink Sink) sinkID {
	return sinkID{pkg: sink.Package, receiver: sink.Receiver, method: sink.Method, pointer: sink.Pointer}
}

// NewGosecAnalyzer creates a golang.org/x/tools/go/analysis.Analyzer
// compatible with gosec's analyzer framework.
func NewGosecAnalyzer(rule *RuleInfo, config *Config) *analysis.Analyzer {
	return &analysis.Analyzer{
		Name:     rule.ID,
		Doc:      rule.Description,
		Run:      makeAnalyzerRunner(rule, config),
		Requires: []*analysis.Analyzer{buildssa.Analyzer},
	}
}

// makeAnalyzerRunner creates the run function for an analyzer.
func makeAnalyzerRunner(rule *RuleInfo, config *Config) func(*analysis.Pass) (interface{}, error) {
	return func(pass *analysis.Pass) (interface{}, error) {
		// Get SSA result using shared helper (same as G602, G115, G407)
		ssaResult, err := ssautil.GetSSAResult(pass)
		if err != nil {
			return nil, fmt.Errorf("taint analysis %s: failed to get SSA result: %w", rule.ID, err)
		}

		shared := ssaResult.Shared
		if shared == nil {
			shared = ssautil.NewPackageAnalysisCache(ssaResult.SSA)
		}
		analyzer := New(config)
		results := analyzer.analyzeCalls(shared)

		// Convert results to gosec issues
		issues := make([]*issue.Issue, 0, len(results))
		// One message per distinct sink rather than per finding: a rule reports
		// at a handful of sinks and can produce thousands of findings, and this
		// path is gated for allocations.
		texts := make(map[sinkID]string, min(len(results), len(analyzer.sinks)))
		for _, result := range results {
			// Map severity string to issue.Score
			var severity issue.Score
			switch rule.Severity {
			case "LOW":
				severity = issue.Low
			case "MEDIUM":
				severity = issue.Medium
			case "HIGH":
				severity = issue.High
			case "CRITICAL":
				severity = issue.High // gosec uses High for critical
			default:
				severity = issue.Medium
			}

			id := newSinkID(result.Sink)
			what, cached := texts[id]
			if !cached {
				what = issueText(rule.Description, result.Sink)
				texts[id] = what
			}

			// Create gosec issue using the standard helper
			newIssue := shared.Snippets.At(
				rule.ID,
				what,
				pass.Fset,
				result.SinkPos,
				severity,
				issue.High, // confidence
			)

			issues = append(issues, newIssue)

			// Report to analysis pass (for use with go vet style tools)
			pass.Reportf(result.SinkPos, "%s: %s", rule.ID, what)
		}

		if len(issues) > 0 {
			return issues, nil
		}
		return nil, nil
	}
}

// Defer graph construction until the first matching call. Packages without
// sinks only need the shared instruction index.
func (a *Analyzer) analyzeCalls(shared *ssautil.PackageAnalysisCache) []Result {
	var results []Result
	for _, call := range shared.Calls() {
		sink, ok := a.isSinkCall(call)
		if !ok {
			continue
		}
		fn := call.Parent()
		if a.paramTaintCache == nil {
			a.prog = fn.Prog
			a.SetCallGraph(shared.CallGraph())
			a.paramTaintCache = make(map[paramKey]bool)
		}
		results = a.checkSink(results, fn, call, sink)
	}
	a.paramTaintCache = nil
	return results
}
