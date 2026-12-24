// (c) Copyright gosec's authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package analyzers

import (
	"go/constant"
	"go/token"

	"golang.org/x/tools/go/analysis"
	"golang.org/x/tools/go/ssa"

	"github.com/securego/gosec/v2/taint"
)

// OpenRedirect returns a configuration for detecting open-redirect vulnerabilities
// where user-controlled data flows into the URL argument of net/http.Redirect.
// See CWE-601.
func OpenRedirect() taint.Config {
	return taint.Config{
		Sources: []taint.Source{
			// Type sources: tainted when received as parameters from external callers.
			// Any read from a *http.Request (FormValue, URL.Query().Get, Cookie, etc.)
			// propagates taint through the existing receiver-based logic in isTainted.
			{Package: "net/http", Name: "Request", Pointer: true},
			{Package: "net/url", Name: "URL", Pointer: true},
			{Package: "net/url", Name: "Values"},
		},
		Sinks: []taint.Sink{
			// http.Redirect(w, r, url, code): only the URL string (arg index 2)
			// is the redirect target. Skipping arg 1 (*http.Request) prevents the
			// receiver itself from being treated as a tainted sink argument.
			{Package: "net/http", Method: "Redirect", CheckArgs: []int{2}, IsArgSafe: isLocalRedirect},
		},
		Sanitizers: []taint.Sanitizer{
			// url.PathEscape / QueryEscape neutralize untrusted path or query
			// fragments embedded into a hard-coded base URL.
			{Package: "net/url", Method: "PathEscape"},
			{Package: "net/url", Method: "QueryEscape"},

			// Numeric conversions cannot produce a URL host or scheme.
			{Package: "strconv", Method: "Atoi"},
			{Package: "strconv", Method: "Itoa"},
			{Package: "strconv", Method: "ParseInt"},
			{Package: "strconv", Method: "ParseUint"},
			{Package: "strconv", Method: "FormatInt"},
			{Package: "strconv", Method: "FormatUint"},
		},
	}
}

// redirectBodies caches SSA rebuilt from the source of imported packages.
var redirectBodies redirectHelperBodies

// redirectPrefixContext carries the active call when a helper's return value is
// being examined, so a returned parameter can be resolved to the argument
// passed at that call site.
type redirectPrefixContext struct {
	call  *ssa.Call
	fn    *ssa.Function
	outer *redirectPrefixContext
}

// isLocalRedirect proves a fixed root-relative prefix on every possible value.
// It does not mark the untrusted suffix as safe for any other sink.
func isLocalRedirect(value ssa.Value) bool {
	return hasLocalRedirectPrefix(value, nil, make(map[ssa.Value]bool), 0)
}

func hasLocalRedirectPrefix(value ssa.Value, ctx *redirectPrefixContext, known map[ssa.Value]bool, depth int) (safe bool) {
	if value == nil || depth >= 64 {
		return false
	}
	if param, ok := value.(*ssa.Parameter); ok && ctx != nil {
		for i, p := range ctx.fn.Params {
			if p == param {
				if i < len(ctx.call.Call.Args) {
					return hasLocalRedirectPrefix(ctx.call.Call.Args[i], ctx.outer, known, depth+1)
				}
				return false
			}
		}
		return false
	}
	if safe, seen := known[value]; seen {
		return safe
	}
	// Fail closed on cycles and remember completed results so shared Phi
	// subgraphs are visited once rather than once per path through them.
	known[value] = false
	defer func() { known[value] = safe }()

	switch value := value.(type) {
	case *ssa.Const:
		if value.Value == nil || value.Value.Kind() != constant.String {
			return false
		}
		prefix := constant.StringVal(value.Value)
		// A lone slash can become a network-path reference when followed by
		// untrusted input. Backslashes can also act as slashes in browsers;
		// reject control characters and whitespace that may be normalized.
		return len(prefix) >= 2 && prefix[0] == '/' && prefix[1] != '/' &&
			prefix[1] != '\\' && prefix[1] > ' ' && prefix[1] != 0x7f
	case *ssa.BinOp:
		return value.Op == token.ADD && hasLocalRedirectPrefix(value.X, ctx, known, depth+1)
	case *ssa.ChangeType:
		return hasLocalRedirectPrefix(value.X, ctx, known, depth+1)
	case *ssa.Convert:
		return hasLocalRedirectPrefix(value.X, ctx, known, depth+1)
	case *ssa.Phi:
		if len(value.Edges) == 0 {
			return false
		}
		for _, edge := range value.Edges {
			if !hasLocalRedirectPrefix(edge, ctx, known, depth+1) {
				return false
			}
		}
		return true
	case *ssa.Call:
		return callResultHasLocalRedirectPrefix(value, 0, ctx, depth+1)
	case *ssa.Extract:
		if call, ok := value.Tuple.(*ssa.Call); ok {
			return callResultHasLocalRedirectPrefix(call, value.Index, ctx, depth+1)
		}
		return false
	default:
		return false
	}
}

// callResultHasLocalRedirectPrefix checks that every value the callee can
// return for result index has a fixed root-relative prefix. Helper bodies are
// inspected in the same package directly and, for imported packages, from
// source rebuilt on demand, so the verdict does not depend on the package
// boundary. Results are not memoized because a returned parameter depends on
// the arguments of this particular call.
func callResultHasLocalRedirectPrefix(call *ssa.Call, index int, ctx *redirectPrefixContext, depth int) bool {
	if call.Call.IsInvoke() {
		return false
	}
	callee := redirectBodies.functionWithBody(call.Call.StaticCallee())
	if callee == nil || len(callee.Blocks) == 0 {
		return false
	}
	inner := &redirectPrefixContext{call: call, fn: callee, outer: ctx}
	// Arguments belong to the caller's SSA, parameters to the callee's; keep
	// memoization separate per function body.
	known := make(map[ssa.Value]bool)
	sawReturn := false
	for _, block := range callee.Blocks {
		for _, instr := range block.Instrs {
			ret, ok := instr.(*ssa.Return)
			if !ok {
				continue
			}
			if index >= len(ret.Results) {
				return false
			}
			sawReturn = true
			if !hasLocalRedirectPrefix(ret.Results[index], inner, known, depth+1) {
				return false
			}
		}
	}
	return sawReturn
}

// newOpenRedirectAnalyzer creates an analyzer for detecting open-redirect
// vulnerabilities via taint analysis (G710).
func newOpenRedirectAnalyzer(id string, description string) *analysis.Analyzer {
	config := OpenRedirect()
	rule := OpenRedirectRule
	rule.ID = id
	rule.Description = description
	return taint.NewGosecAnalyzer(&rule, &config)
}
