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
	"path"
	"regexp"
	"strings"

	"github.com/securego/gosec/v2"
	"github.com/securego/gosec/v2/issue"
)

type badTempFile struct {
	callListRule
	args          *regexp.Regexp
	argCalls      gosec.CallList
	nestedCalls   gosec.CallList
	formatCalls   gosec.CallList
	openFileCalls gosec.CallList
}

// tempPathValue resolves string compile-time constants, including named
// constants and concatenations of constants.
func tempPathValue(n ast.Node, c *gosec.Context) (string, bool) {
	if expr, ok := n.(ast.Expr); ok {
		if tv, ok := c.Info.Types[expr]; ok && tv.Value != nil && tv.Value.Kind() == constant.String {
			return constant.StringVal(tv.Value), true
		}
	}
	s, err := gosec.GetString(n)
	return s, err == nil
}

// joinedTempPath joins the leading constant elements of a path.Join or
// filepath.Join call, so that filepath.Join("/", "tmp", name) resolves to
// "/tmp". A path.Clean or filepath.Clean call is resolved the same way, as
// Join cleans its result. It returns false if the first element is not a
// constant.
func joinedTempPath(call *ast.CallExpr, c *gosec.Context) (string, bool) {
	var elems []string
	for _, arg := range call.Args {
		s, ok := tempPathValue(arg, c)
		if !ok {
			break
		}
		elems = append(elems, s)
	}
	if len(elems) == 0 {
		return "", false
	}
	return path.Join(elems...), true
}

// formatTempDir returns the directory a constant format string starts with,
// so that fmt.Sprintf("/tmp/%s.log", name) resolves to "/tmp". Only the text
// before the first verb is used, up to its last slash, since "/tmp%s" could
// expand to a path outside "/tmp".
func formatTempDir(format string) string {
	prefix, _, found := strings.Cut(format, "%")
	if found {
		prefix = prefix[:strings.LastIndex(prefix, "/")+1]
	}
	return path.Clean(prefix)
}

// localVarValue returns the value a local variable is initialized with where
// it is declared, so that a path stored in a variable is checked like one
// passed inline. It returns nil for parameters, package-level variables and
// declarations that don't assign each variable its own value.
func localVarValue(ident *ast.Ident, c *gosec.Context) ast.Expr {
	v, ok := c.Info.Uses[ident].(*types.Var)
	if !ok || ident.Obj == nil || v.Parent() == nil || v.Parent() == v.Pkg().Scope() {
		return nil
	}
	switch decl := ident.Obj.Decl.(type) {
	case *ast.AssignStmt:
		if len(decl.Lhs) == len(decl.Rhs) {
			for i, lhs := range decl.Lhs {
				if lhs.Pos() == v.Pos() {
					return decl.Rhs[i]
				}
			}
		}
	case *ast.ValueSpec:
		if len(decl.Names) == len(decl.Values) {
			for i, name := range decl.Names {
				if name.Pos() == v.Pos() {
					return decl.Values[i]
				}
			}
		}
	}
	return nil
}

func (t *badTempFile) findTempDirArgs(n ast.Node, c *gosec.Context, suspect ast.Node) *issue.Issue {
	if s, ok := tempPathValue(suspect, c); ok {
		if gosec.RegexMatchWithCache(t.args, s) {
			return c.NewIssue(n, t.ID(), t.What, t.Severity, t.Confidence)
		}
		return nil
	}
	if ce := t.argCalls.ContainsPkgCallExpr(suspect, c, false); ce != nil {
		return c.NewIssue(n, t.ID(), t.What, t.Severity, t.Confidence)
	}
	if be, ok := suspect.(*ast.BinaryExpr); ok {
		if ops := gosec.GetBinaryExprOperands(be); len(ops) != 0 {
			return t.findTempDirArgs(n, c, ops[0])
		}
		return nil
	}
	if ce := t.nestedCalls.ContainsPkgCallExpr(suspect, c, false); ce != nil && len(ce.Args) != 0 {
		if s, ok := joinedTempPath(ce, c); ok {
			if gosec.RegexMatchWithCache(t.args, s) {
				return c.NewIssue(n, t.ID(), t.What, t.Severity, t.Confidence)
			}
			return nil
		}
		return t.findTempDirArgs(n, c, ce.Args[0])
	}
	if ce := t.formatCalls.ContainsPkgCallExpr(suspect, c, false); ce != nil && len(ce.Args) != 0 {
		if format, ok := tempPathValue(ce.Args[0], c); ok && gosec.RegexMatchWithCache(t.args, formatTempDir(format)) {
			return c.NewIssue(n, t.ID(), t.What, t.Severity, t.Confidence)
		}
		return nil
	}
	if ident, ok := suspect.(*ast.Ident); ok {
		if value := localVarValue(ident, c); value != nil {
			return t.findTempDirArgs(n, c, value)
		}
	}
	return nil
}

func tempFileFlagValue(expr ast.Expr, c *gosec.Context, depth int) (int64, bool) {
	if depth > 10 {
		return 0, false
	}
	if tv, ok := c.Info.Types[expr]; ok && tv.Value != nil && tv.Value.Kind() == constant.Int {
		return constant.Int64Val(tv.Value)
	}
	switch e := ast.Unparen(expr).(type) {
	case *ast.Ident:
		if assignedAfterDecl(e, c) {
			return 0, false
		}
		value := localVarValue(e, c)
		if value == nil {
			return 0, false
		}
		return tempFileFlagValue(value, c, depth+1)
	case *ast.BinaryExpr:
		if e.Op != token.OR {
			return 0, false
		}
		x, okX := tempFileFlagValue(e.X, c, depth+1)
		y, okY := tempFileFlagValue(e.Y, c, depth+1)
		if !okX || !okY {
			return 0, false
		}
		return x | y, true
	}
	return 0, false
}

// createsFile reports whether the flag passed to os.OpenFile includes O_CREATE.
// O_CREATE is looked up in the os package the code was type-checked against,
// as its value depends on the target platform.
func createsFile(call *ast.CallExpr, c *gosec.Context) bool {
	_, obj := gosec.GetCallObject(call, c)
	if obj == nil || obj.Pkg() == nil {
		return false
	}
	create, ok := obj.Pkg().Scope().Lookup("O_CREATE").(*types.Const)
	if !ok {
		return false
	}
	flag, ok := tempFileFlagValue(call.Args[1], c, 0)
	mask, maskOK := constant.Int64Val(create.Val())
	return ok && maskOK && flag&mask != 0
}

func (t *badTempFile) Match(n ast.Node, c *gosec.Context) (gi *issue.Issue, err error) {
	// Code that does not compile can call these functions without arguments.
	if node := t.calls.ContainsPkgCallExpr(n, c, false); node != nil && len(node.Args) > 0 {
		return t.findTempDirArgs(n, c, node.Args[0]), nil
	}
	if node := t.openFileCalls.ContainsPkgCallExpr(n, c, false); node != nil && len(node.Args) == 3 {
		if createsFile(node, c) {
			return t.findTempDirArgs(n, c, node.Args[0]), nil
		}
	}
	return nil, nil
}

// NewBadTempFile detects direct writes to predictable path in temporary directory
func NewBadTempFile(id string, _ gosec.Config) (gosec.Rule, []ast.Node) {
	rule := &badTempFile{
		callListRule:  newCallListRule(id, "File creation in shared tmp directory without using ioutil.Tempfile", issue.Medium, issue.High),
		args:          regexp.MustCompile(`^(/(usr|var))?/tmp(/.*)?$`),
		argCalls:      gosec.NewCallList(),
		nestedCalls:   gosec.NewCallList(),
		formatCalls:   gosec.NewCallList(),
		openFileCalls: gosec.NewCallList(),
	}
	rule.Add("io/ioutil", "WriteFile")
	rule.AddAll("os", "Create", "WriteFile")
	rule.openFileCalls.Add("os", "OpenFile")
	rule.argCalls.Add("os", "TempDir")
	rule.nestedCalls.AddAll("path", "Join", "Clean")
	rule.nestedCalls.AddAll("path/filepath", "Join", "Clean")
	rule.formatCalls.Add("fmt", "Sprintf")
	return rule, []ast.Node{(*ast.CallExpr)(nil)}
}
