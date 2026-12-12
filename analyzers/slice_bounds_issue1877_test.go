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
	"go/ast"
	"go/importer"
	"go/parser"
	"go/token"
	"go/types"
	"testing"

	"golang.org/x/tools/go/analysis"
	"golang.org/x/tools/go/analysis/passes/buildssa"
	"golang.org/x/tools/go/ssa"

	"github.com/securego/gosec/v2/internal/ssautil"
	"github.com/securego/gosec/v2/issue"
)

func runSliceBoundsIssue1877(t *testing.T, src string) []*issue.Issue {
	t.Helper()
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, "p.go", src, 0)
	if err != nil {
		t.Fatalf("parser.ParseFile: %v", err)
	}
	conf := types.Config{Importer: importer.Default()}
	info := &types.Info{
		Types: make(map[ast.Expr]types.TypeAndValue),
		Defs:  make(map[*ast.Ident]types.Object),
		Uses:  make(map[*ast.Ident]types.Object),
	}
	pkg, err := conf.Check("p", fset, []*ast.File{f}, info)
	if err != nil {
		t.Fatalf("types.Check: %v", err)
	}
	prog := ssa.NewProgram(fset, ssa.SanityCheckFunctions)
	ssapkg := prog.CreatePackage(pkg, []*ast.File{f}, info, true)
	ssapkg.Build()

	var srcFuncs []*ssa.Function
	for _, member := range ssapkg.Members {
		if fn, ok := member.(*ssa.Function); ok {
			srcFuncs = append(srcFuncs, fn)
			srcFuncs = append(srcFuncs, fn.AnonFuncs...)
		}
	}

	pass := &analysis.Pass{
		Analyzer:  newSliceBoundsAnalyzer("G602", "slice bounds check"),
		Fset:      fset,
		Files:     []*ast.File{f},
		Pkg:       pkg,
		TypesInfo: info,
		ResultOf: map[*analysis.Analyzer]any{
			buildssa.Analyzer: &ssautil.SSAAnalyzerResult{
				SSA: &buildssa.SSA{
					Pkg:      ssapkg,
					SrcFuncs: srcFuncs,
				},
			},
		},
		Report: func(d analysis.Diagnostic) {},
	}

	res, err := runSliceBounds(pass)
	if err != nil {
		t.Fatalf("runSliceBounds: %v", err)
	}
	if res == nil {
		return nil
	}
	issues, ok := res.([]*issue.Issue)
	if !ok {
		t.Fatalf("unexpected result type: %T", res)
	}
	return issues
}

// TestSliceBoundsEqualityZeroGuardIssue1877 checks that accesses guarded by
// len(s) == 0 (early return, short-circuit, sub-slice, and a guarded handler
// reached with an empty sub-slice of a literal) are not reported when the
// slice comes from a slice literal, while an unguarded access still is.
func TestSliceBoundsEqualityZeroGuardIssue1877(t *testing.T) {
	tests := []struct {
		name       string
		src        string
		wantIssues int
	}{
		{
			name: "issue repro flags only the unguarded access",
			src: `package p

func equalityGuard(args []string) string {
	if len(args) == 0 {
		return ""
	}
	return args[0]
}

func shortCircuit(args []string) bool {
	return len(args) == 0 || args[0] == "-h"
}

func subslice(args []string) []string {
	if len(args) == 0 {
		return nil
	}
	return args[1:]
}

func lessThanGuard(args []string) string {
	if len(args) < 1 {
		return ""
	}
	return args[0]
}

func unguarded(args []string) string {
	return args[0]
}

func EmptyLiteral() {
	_ = equalityGuard([]string{})
	_ = shortCircuit([]string{})
	_ = subslice([]string{})
	_ = lessThanGuard([]string{})
	_ = unguarded([]string{})
}

func handler(args []string) string {
	if len(args) == 0 {
		return ""
	}
	return args[0]
}

func Dispatch() string {
	args := []string{"cmd"}
	return handler(args[1:])
}
`,
			wantIssues: 1,
		},
		{
			name: "reversed equality guard",
			src: `package p

func f(args []string) string {
	if 0 == len(args) {
		return ""
	}
	return args[0]
}

func g() string {
	return f([]string{})
}
`,
			wantIssues: 0,
		},
		{
			name: "index beyond the minimum length the guard proves",
			src: `package p

func f(args []string) string {
	if len(args) == 0 {
		return ""
	}
	return args[1]
}

func g() string {
	return f([]string{})
}
`,
			wantIssues: 1,
		},
		{
			name: "access inside the empty branch is still reported",
			src: `package p

func f(args []string) string {
	if len(args) == 0 {
		return args[0]
	}
	return ""
}

func g() string {
	return f([]string{})
}
`,
			wantIssues: 1,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			issues := runSliceBoundsIssue1877(t, tt.src)
			if len(issues) != tt.wantIssues {
				t.Fatalf("expected %d issues, got %d", tt.wantIssues, len(issues))
			}
		})
	}
}
