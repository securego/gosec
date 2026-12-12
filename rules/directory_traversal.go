package rules

import (
	"go/ast"
	"go/constant"
	"regexp"
	"strconv"

	"github.com/securego/gosec/v2"
	"github.com/securego/gosec/v2/issue"
)

type traversal struct {
	callListRule
	pattern *regexp.Regexp
}

func (r *traversal) Match(n ast.Node, ctx *gosec.Context) (*issue.Issue, error) {
	// Resolve the call through the type information instead of matching
	// the source text: an aliased import (h "net/http") is still
	// net/http.Dir, and a local variable named http is not.
	call := r.calls.ContainsPkgCallExpr(n, ctx, false)
	if call == nil || len(call.Args) != 1 {
		return nil, nil
	}
	// Only a compile-time constant directory can be judged statically.
	// This covers literals as before, plus named constants and constant
	// expressions such as http.Dir(root) with const root = "/".
	tv, ok := ctx.Info.Types[call.Args[0]]
	if !ok || tv.Value == nil || tv.Value.Kind() != constant.String {
		return nil, nil
	}
	// Match the configured pattern against the canonical form so custom
	// patterns keep working regardless of how the constant was written.
	str := "http.Dir(" + strconv.Quote(constant.StringVal(tv.Value)) + ")"
	if gosec.RegexMatchWithCache(r.pattern, str) {
		return ctx.NewIssue(call, r.ID(), r.What, r.Severity, r.Confidence), nil
	}
	return nil, nil
}

// NewDirectoryTraversal attempts to find the use of http.Dir("/")
func NewDirectoryTraversal(id string, conf gosec.Config) (gosec.Rule, []ast.Node) {
	pattern := `http\.Dir\("\/"\)`
	if val, ok := conf[id]; ok {
		conf := val.(map[string]interface{})
		if configPattern, ok := conf["pattern"]; ok {
			if cfgPattern, ok := configPattern.(string); ok {
				pattern = cfgPattern
			}
		}
	}

	rule := &traversal{
		callListRule: newCallListRule(id, "Potential directory traversal", issue.Medium, issue.Medium),
		pattern:      regexp.MustCompile(pattern),
	}
	rule.Add("net/http", "Dir")
	return rule, []ast.Node{(*ast.CallExpr)(nil)}
}
