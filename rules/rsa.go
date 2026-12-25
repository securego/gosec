// (c) Copyright 2016 Hewlett Packard Enterprise Development LP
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

package rules

import (
	"go/ast"
	"go/constant"
	"go/token"
	"go/types"
	"math"
	"strconv"

	"github.com/securego/gosec/v2"
	"github.com/securego/gosec/v2/issue"
)

type weakKeyStrength struct {
	callListRule
	multiPrimeCalls gosec.CallList
	bits            int
}

// Match overrides the base to check the bits argument of rsa.GenerateKey and
// rsa.GenerateMultiPrimeKey
func (w *weakKeyStrength) Match(n ast.Node, c *gosec.Context) (*issue.Issue, error) {
	// Code that does not compile can pass too few arguments.
	// rsa.GenerateKey(random, bits)
	if callExpr := w.calls.ContainsPkgCallExpr(n, c, false); callExpr != nil && len(callExpr.Args) > 1 {
		return w.checkBits(n, callExpr.Args[1], c), nil
	}
	// rsa.GenerateMultiPrimeKey(random, nprimes, bits)
	if callExpr := w.multiPrimeCalls.ContainsPkgCallExpr(n, c, false); callExpr != nil && len(callExpr.Args) > 2 {
		return w.checkBits(n, callExpr.Args[2], c), nil
	}
	return nil, nil
}

func (w *weakKeyStrength) checkBits(n ast.Node, expr ast.Expr, c *gosec.Context) *issue.Issue {
	if bits, ok := rsaKeyBits(expr, c); ok && bits < int64(w.bits) {
		return c.NewIssue(n, w.ID(), w.What, w.Severity, w.Confidence)
	}
	return nil
}

// rsaKeyBits resolves integer compile-time constants, including named
// constants and expressions such as 1<<10, and local variables that are set
// once from such a constant (bits := 1024).
func rsaKeyBits(expr ast.Expr, c *gosec.Context) (int64, bool) {
	if tv, ok := c.Info.Types[expr]; ok && tv.Value != nil && tv.Value.Kind() == constant.Int {
		return constant.Int64Val(tv.Value)
	}
	if ident, ok := ast.Unparen(expr).(*ast.Ident); ok {
		if value := localVarValue(ident, c); value != nil && !assignedAfterDecl(ident, c) {
			return rsaKeyBits(value, c)
		}
	}
	bits, err := gosec.GetInt(expr)
	return bits, err == nil
}

// assignedAfterDecl reports whether the variable ident refers to may
// change after its declaration: it is assigned again, incremented or
// decremented, used as a range variable, or has its address taken. Only the
// variable's scope is searched: its block, or the files of its package.
func assignedAfterDecl(ident *ast.Ident, c *gosec.Context) bool {
	v, ok := c.Info.Uses[ident].(*types.Var)
	if !ok {
		return true
	}
	file := gosec.ContainingFile(v, c)
	if file == nil {
		return true
	}
	files := []*ast.File{file}
	start, end := v.Parent().Pos(), v.Parent().End()
	if v.Parent() == v.Pkg().Scope() {
		// A package scope has no position, and any file of the package can change v.
		files, start, end = c.PkgFiles, token.NoPos, token.Pos(math.MaxInt)
	}
	refersToV := func(e ast.Expr) bool {
		id, ok := ast.Unparen(e).(*ast.Ident)
		return ok && c.Info.Uses[id] == v
	}
	changed := false
	inspect := func(n ast.Node) bool {
		if changed || n == nil || n.End() < start || n.Pos() > end {
			return false
		}
		switch n := n.(type) {
		case *ast.AssignStmt:
			for _, lhs := range n.Lhs {
				changed = changed || refersToV(lhs)
			}
		case *ast.IncDecStmt:
			changed = refersToV(n.X)
		case *ast.RangeStmt:
			changed = (n.Key != nil && refersToV(n.Key)) || (n.Value != nil && refersToV(n.Value))
		case *ast.UnaryExpr:
			changed = n.Op == token.AND && refersToV(n.X)
		}
		return !changed
	}
	for _, f := range files {
		ast.Inspect(f, inspect)
	}
	return changed
}

// NewWeakKeyStrength builds a rule that detects RSA keys < 2048 bits
func NewWeakKeyStrength(id string, _ gosec.Config) (gosec.Rule, []ast.Node) {
	bits := 2048
	rule := &weakKeyStrength{
		callListRule:    newCallListRule(id, "RSA keys should be at least "+strconv.Itoa(bits)+" bits", issue.Medium, issue.High),
		multiPrimeCalls: gosec.NewCallList(),
		bits:            bits,
	}
	rule.Add("crypto/rsa", "GenerateKey")
	rule.multiPrimeCalls.Add("crypto/rsa", "GenerateMultiPrimeKey")
	return rule, []ast.Node{(*ast.CallExpr)(nil)}
}
