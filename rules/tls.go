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

//go:generate tlsconfig

package rules

import (
	"fmt"
	"go/ast"
	"go/constant"
	"go/token"
	"go/types"
	"math"
	"slices"

	"github.com/securego/gosec/v2"
	"github.com/securego/gosec/v2/issue"
)

type insecureConfigTLS struct {
	issue.MetaData
	MinVersion        int64
	MaxVersion        int64
	requiredType      string
	goodCiphers       []string
	actualMinVersions []int64
	actualMaxVersions []int64
	minVersionSet     bool
	maxVersionSet     bool
}

// maxCipherSuitesDepth bounds how many variables, conversions, and append calls
// are followed when resolving TLS settings.
const maxCipherSuitesDepth = 8

func (t *insecureConfigTLS) processTLSCipherSuites(n ast.Node, c *gosec.Context) *issue.Issue {
	return t.checkCipherSuites(n, c, 0)
}

// checkCipherSuites reports the first cipher suite outside the good list in a
// slice literal, a variable holding one, or an append call building one.
func (t *insecureConfigTLS) checkCipherSuites(n ast.Node, c *gosec.Context, depth int) *issue.Issue {
	if depth > maxCipherSuitesDepth {
		return nil
	}
	switch e := n.(type) {
	case *ast.CompositeLit:
		for _, elt := range e.Elts {
			if issue := t.checkCipherSuite(elt, c); issue != nil {
				return issue
			}
		}
	case *ast.ParenExpr:
		return t.checkCipherSuites(e.X, c, depth+1)
	case *ast.Ident:
		for _, val := range varValues(e, c) {
			if issue := t.checkCipherSuites(val, c, depth+1); issue != nil {
				return issue
			}
		}
	case *ast.CallExpr:
		if !isBuiltinAppend(e, c) || len(e.Args) == 0 {
			return nil
		}
		if issue := t.checkCipherSuites(e.Args[0], c, depth+1); issue != nil {
			return issue
		}
		if e.Ellipsis.IsValid() {
			if len(e.Args) == 2 {
				return t.checkCipherSuites(e.Args[1], c, depth+1)
			}
			return nil
		}
		for _, arg := range e.Args[1:] {
			if issue := t.checkCipherSuite(arg, c); issue != nil {
				return issue
			}
		}
	}
	return nil
}

func (t *insecureConfigTLS) checkCipherSuite(elt ast.Expr, c *gosec.Context) *issue.Issue {
	if ident, ok := elt.(*ast.SelectorExpr); ok {
		cipherName := ident.Sel.Name
		if !slices.Contains(t.goodCiphers, cipherName) {
			msg := fmt.Sprintf("TLS Bad Cipher Suite: %s", cipherName)
			return c.NewIssue(ident, t.ID(), msg, issue.High, issue.High)
		}
	}
	return nil
}

func isBuiltinAppend(call *ast.CallExpr, c *gosec.Context) bool {
	ident, ok := call.Fun.(*ast.Ident)
	if !ok {
		return false
	}
	builtin, ok := c.Info.Uses[ident].(*types.Builtin)
	return ok && builtin.Name() == "append"
}

// postQuantumCurves are the hybrid ML-KEM key exchanges in crypto/tls. Since
// Go 1.24 a nil CurvePreferences enables X25519MLKEM768 by default (and from
// Go 1.26 SecP256r1MLKEM768 and SecP384r1MLKEM1024 too); setting the field
// enables only the listed key exchanges.
var postQuantumCurves = []string{
	"X25519MLKEM768",
	"SecP256r1MLKEM768",
	"SecP384r1MLKEM1024",
	"MLKEM1024",
}

func (t *insecureConfigTLS) processTLSCurvePreferences(n ast.Node, c *gosec.Context) *issue.Issue {
	curves, ok := n.(*ast.CompositeLit)
	if !ok || len(curves.Elts) == 0 {
		// Unset, empty or non-literal values keep the default or cannot be resolved.
		return nil
	}
	for _, elt := range curves.Elts {
		ident, ok := elt.(*ast.SelectorExpr)
		if !ok {
			return nil
		}
		if slices.Contains(postQuantumCurves, ident.Sel.Name) {
			return nil
		}
	}
	return c.NewIssue(curves, t.ID(), "TLS CurvePreferences disables post-quantum key exchange", issue.Low, issue.High)
}

func resolveTLSVersions(expr ast.Expr, c *gosec.Context, depth int) []int64 {
	if depth > maxCipherSuitesDepth {
		return nil
	}

	if val, err := gosec.GetInt(expr); err == nil {
		return []int64{val}
	}

	if tv, ok := c.Info.Types[expr]; ok && tv.Value != nil && tv.Value.Kind() == constant.Int {
		if val, exact := constant.Int64Val(tv.Value); exact {
			return []int64{val}
		}
	}

	switch e := expr.(type) {
	case *ast.ParenExpr:
		return resolveTLSVersions(e.X, c, depth+1)
	case *ast.CallExpr:
		// A type conversion such as uint16(v) keeps the value of v.
		if len(e.Args) == 1 {
			if tv, ok := c.Info.Types[e.Fun]; ok && tv.IsType() {
				return resolveTLSVersions(e.Args[0], c, depth+1)
			}
		}
	case *ast.Ident:
		var versions []int64
		for _, val := range varValues(e, c) {
			versions = append(versions, resolveTLSVersions(val, c, depth+1)...)
		}
		return versions
	}

	return nil
}

func (t *insecureConfigTLS) resolveBoolConst(expr ast.Expr, c *gosec.Context) (bool, bool) {
	if val, ok := boolConst(expr, c); ok {
		return val, true
	}
	// The initial value of a variable only counts if nothing changes it later.
	if id, ok := ast.Unparen(expr).(*ast.Ident); ok && !assignedAfterDecl(id, c) {
		if init := t.findDefinition(c.Info.ObjectOf(id), c); init != nil {
			return boolConst(init, c)
		}
	}
	return false, false // unknown
}

// boolConst returns the value of a constant boolean expression. The constant can
// be declared in another file or package.
func boolConst(expr ast.Expr, c *gosec.Context) (bool, bool) {
	tv, ok := c.Info.Types[expr]
	if !ok || tv.Value == nil || tv.Value.Kind() != constant.Bool {
		return false, false
	}
	return constant.BoolVal(tv.Value), true
}

func (t *insecureConfigTLS) processTLSConfVal(key ast.Expr, value ast.Expr, c *gosec.Context) *issue.Issue {
	if ident, ok := key.(*ast.Ident); ok {
		switch ident.Name {
		case "InsecureSkipVerify":
			val, known := t.resolveBoolConst(value, c)
			if known && val {
				return c.NewIssue(value, t.ID(), "TLS InsecureSkipVerify set to true.", issue.High, issue.High)
			}
			if !known {
				return c.NewIssue(value, t.ID(), "TLS InsecureSkipVerify may be set to true.", issue.High, issue.Low)
			}

		case "PreferServerCipherSuites":
			val, known := t.resolveBoolConst(value, c)
			if known && !val {
				return c.NewIssue(value, t.ID(), "TLS PreferServerCipherSuites set to false.", issue.Medium, issue.High)
			}
			if !known {
				return c.NewIssue(value, t.ID(), "TLS PreferServerCipherSuites may be set to false.", issue.Medium, issue.Low)
			}

		case "MinVersion":
			t.minVersionSet = true
			t.actualMinVersions = resolveTLSVersions(value, c, 0)

		case "MaxVersion":
			t.maxVersionSet = true
			t.actualMaxVersions = resolveTLSVersions(value, c, 0)

		case "CipherSuites":
			return t.processTLSCipherSuites(value, c)

		case "CurvePreferences":
			return t.processTLSCurvePreferences(value, c)
		}
	}
	return nil
}

func (t *insecureConfigTLS) processTLSConf(n ast.Node, c *gosec.Context) *issue.Issue {
	if kve, ok := n.(*ast.KeyValueExpr); ok {
		return t.processTLSConfVal(kve.Key, kve.Value, c)
	}

	if assign, ok := n.(*ast.AssignStmt); ok {
		if len(assign.Lhs) < 1 || len(assign.Rhs) < 1 {
			return nil
		}
		if selector, ok := assign.Lhs[0].(*ast.SelectorExpr); ok {
			return t.processTLSConfVal(selector.Sel, assign.Rhs[0], c)
		}
	}
	return nil
}

// varValues returns the expressions assigned to the variable ident refers to:
// its declaration initializer and any later assignments within its scope (prior
// to ident for local variables, or across the package for package variables).
func varValues(ident *ast.Ident, c *gosec.Context) []ast.Expr {
	if c.Info == nil {
		return nil
	}
	v, ok := c.Info.Uses[ident].(*types.Var)
	if !ok || v.Parent() == nil || v.Pkg() == nil {
		return nil
	}
	file := gosec.ContainingFile(v, c)
	if file == nil {
		return nil
	}
	files := []*ast.File{file}
	start, end := v.Parent().Pos(), v.Parent().End()
	isPkgLevel := v.Parent() == v.Pkg().Scope()
	if isPkgLevel {
		// A package scope has no position, and any file of the package can set v.
		files, start, end = c.PkgFiles, token.NoPos, token.Pos(math.MaxInt)
	}

	var values []ast.Expr
	inspect := func(n ast.Node) bool {
		if n == nil || n.End() < start || n.Pos() > end {
			return false
		}
		switch n := n.(type) {
		case *ast.ValueSpec:
			if n.Pos() <= ident.Pos() && ident.Pos() < n.End() {
				return true
			}
			if !isPkgLevel && n.End() > ident.Pos() {
				return true
			}
			if len(n.Names) == len(n.Values) {
				for i, name := range n.Names {
					if c.Info.Defs[name] == v {
						values = append(values, n.Values[i])
					}
				}
			}
		case *ast.AssignStmt:
			if n.Tok != token.DEFINE && n.Tok != token.ASSIGN {
				return true
			}
			if n.Pos() <= ident.Pos() && ident.Pos() < n.End() {
				return true
			}
			// A local variable set after ident does not change the value read at ident.
			if !isPkgLevel && n.End() > ident.Pos() {
				return true
			}
			if len(n.Lhs) == len(n.Rhs) {
				for i, lhs := range n.Lhs {
					if id, ok := ast.Unparen(lhs).(*ast.Ident); ok && c.Info.ObjectOf(id) == v {
						values = append(values, n.Rhs[i])
					}
				}
			}
		}
		return true
	}
	for _, f := range files {
		ast.Inspect(f, inspect)
	}
	return values
}

func (t *insecureConfigTLS) findDefinition(obj types.Object, c *gosec.Context) ast.Expr {
	file := gosec.ContainingFile(obj, c)
	if file == nil {
		return nil
	}

	var initializer ast.Expr
	ast.Inspect(file, func(n ast.Node) bool {
		if initializer != nil {
			return false
		}
		switch n := n.(type) {
		case *ast.ValueSpec:
			for i, name := range n.Names {
				if name.Pos() == obj.Pos() && i < len(n.Values) {
					initializer = n.Values[i]
					return false
				}
			}
		case *ast.AssignStmt:
			for i, lhs := range n.Lhs {
				if id, ok := lhs.(*ast.Ident); ok && id.Pos() == obj.Pos() && i < len(n.Rhs) {
					initializer = n.Rhs[i]
					return false
				}
			}
		}
		return true
	})
	return initializer
}

func (t *insecureConfigTLS) isSafeDefault() bool {
	major, minor, _ := gosec.GoVersion()
	return major > 1 || (major == 1 && minor >= 18)
}

func (t *insecureConfigTLS) checkVersion(n ast.Node, c *gosec.Context) *issue.Issue {
	// Flag explicitly low MinVersion.
	// Since Go 1.18+, MinVersion 0 means "use default" which is
	// TLS 1.2 — safe and not worth flagging.
	if t.minVersionSet {
		if len(t.actualMinVersions) == 0 {
			if !t.isSafeDefault() {
				return c.NewIssue(n, t.ID(), "TLS MinVersion too low.", issue.High, issue.High)
			}
		}
		for _, ver := range t.actualMinVersions {
			if ver == 0 && t.isSafeDefault() {
				continue
			}
			if ver < t.MinVersion {
				return c.NewIssue(n, t.ID(), "TLS MinVersion too low.", issue.High, issue.High)
			}
		}
	}

	// Handle MaxVersion.
	// MaxVersion 0 means "use latest" which is always safe.
	if t.maxVersionSet {
		for _, ver := range t.actualMaxVersions {
			if ver != 0 && ver < t.MaxVersion {
				return c.NewIssue(n, t.ID(), "TLS MaxVersion too low.", issue.High, issue.High)
			}
		}
	}

	return nil
}

func (t *insecureConfigTLS) resetVersion() {
	t.actualMinVersions = nil
	t.actualMaxVersions = nil
	t.minVersionSet = false
	t.maxVersionSet = false
}

func (t *insecureConfigTLS) Match(n ast.Node, c *gosec.Context) (*issue.Issue, error) {
	if complit, ok := n.(*ast.CompositeLit); ok {
		// Use the type of the literal itself rather than complit.Type, which is
		// nil when the type is elided as in []*tls.Config{{MinVersion: v}}.
		actualType := c.Info.TypeOf(complit)
		if ptr, ok := actualType.(*types.Pointer); ok {
			actualType = ptr.Elem()
		}
		if actualType != nil && actualType.String() == t.requiredType {
			defer t.resetVersion()
			for _, elt := range complit.Elts {
				if issue := t.processTLSConf(elt, c); issue != nil {
					return issue, nil
				}
			}
			if issue := t.checkVersion(complit, c); issue != nil {
				return issue, nil
			}
			return nil, nil
		}
	}

	if assign, ok := n.(*ast.AssignStmt); ok && len(assign.Lhs) > 0 {
		if selector, ok := assign.Lhs[0].(*ast.SelectorExpr); ok {
			actualType := c.Info.TypeOf(selector.X)
			if ptr, ok := actualType.(*types.Pointer); ok {
				actualType = ptr.Elem()
			}
			if actualType != nil && actualType.String() == t.requiredType {
				defer t.resetVersion()
				if issue := t.processTLSConf(assign, c); issue != nil {
					return issue, nil
				}
				return t.checkVersion(assign, c), nil
			}
		}
	}

	return nil, nil
}
