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
	"fmt"
	"go/ast"
	"go/constant"
	"go/types"
	"io/fs"
	"slices"
	"strconv"

	"github.com/securego/gosec/v2"
	"github.com/securego/gosec/v2/issue"
)

type filePermissions struct {
	issue.MetaData
	mode  int64
	pkgs  []string
	calls []string
	// methods are full method names (e.g. "(*os.File).Chmod") that take the
	// file mode as their last argument.
	methods []string
}

func getConfiguredMode(conf map[string]interface{}, configKey string, defaultMode int64) int64 {
	mode := defaultMode
	if value, ok := conf[configKey]; ok {
		switch value := value.(type) {
		case int64:
			mode = value
		case string:
			if m, e := strconv.ParseInt(value, 0, 64); e != nil {
				mode = defaultMode
			} else {
				mode = m
			}
		}
	}
	return mode
}

func modeIsSubset(subset int64, superset int64) bool {
	return (subset | superset) == superset
}

// Match checks if the rule is matched.
func (r *filePermissions) Match(n ast.Node, c *gosec.Context) (*issue.Issue, error) {
	for _, pkg := range r.pkgs {
		if callexpr, matched := gosec.MatchCallByPackage(n, c, pkg, r.calls...); matched {
			if r.isTooPermissive(callexpr, c) {
				return c.NewIssue(n, r.ID(), r.What, r.Severity, r.Confidence), nil
			}
		}
	}
	if callexpr, matched := matchMethod(n, c, r.methods...); matched {
		if r.isTooPermissive(callexpr, c) {
			return c.NewIssue(n, r.ID(), r.What, r.Severity, r.Confidence), nil
		}
	}
	return nil, nil
}

func (r *filePermissions) isTooPermissive(callexpr *ast.CallExpr, c *gosec.Context) bool {
	if len(callexpr.Args) == 0 {
		return false
	}
	// OpenFile only uses the mode when it creates the file, so a flag that is
	// known not to include O_CREATE makes the mode irrelevant.
	if isOpenFile(callexpr, c) {
		if creates, known := openFlagCreates(callexpr, c); known && !creates {
			return false
		}
	}
	modeArg := callexpr.Args[len(callexpr.Args)-1]
	mode, ok := fileModeValue(modeArg, c)
	// The sticky bit grants no access, so it is left out of the comparison.
	return ok && !modeIsSubset(mode&^int64(fs.ModeSticky), r.mode) || isOsPerm(modeArg)
}

// isOpenFile reports whether call is os.OpenFile or (*os.Root).OpenFile.
func isOpenFile(call *ast.CallExpr, c *gosec.Context) bool {
	_, obj := gosec.GetCallObject(call, c)
	fn, ok := obj.(*types.Func)
	return ok && len(call.Args) == 3 && (fn.FullName() == "os.OpenFile" || fn.FullName() == "(*os.Root).OpenFile")
}

// matchMethod matches calls to the given methods, identified by their full
// name (e.g. "(*os.File).Chmod"), including calls through a type that embeds
// the receiver.
func matchMethod(n ast.Node, c *gosec.Context, fullNames ...string) (*ast.CallExpr, bool) {
	if len(fullNames) == 0 {
		return nil, false
	}
	callexpr, obj := gosec.GetCallObject(n, c)
	fn, ok := obj.(*types.Func)
	if callexpr == nil || !ok || !slices.Contains(fullNames, fn.FullName()) {
		return nil, false
	}
	return callexpr, true
}

// fileModeValue resolves integer compile-time constants, including named
// constants, constant expressions (e.g. 0600|0066), and type conversions.
// fileModeValue resolves integer compile-time constants, such as 0o777 or
// os.FileMode(0o777), and local variables that are set once from such a
// constant (mode := os.FileMode(0o777)).
func fileModeValue(expr ast.Expr, c *gosec.Context) (int64, bool) {
	if tv, ok := c.Info.Types[expr]; ok && tv.Value != nil && tv.Value.Kind() == constant.Int {
		return constant.Int64Val(tv.Value)
	}
	if ident, ok := ast.Unparen(expr).(*ast.Ident); ok {
		if value := localVarValue(ident, c); value != nil && !assignedAfterDecl(ident, c) {
			return fileModeValue(value, c)
		}
	}
	mode, err := gosec.GetInt(expr)
	return mode, err == nil
}

// isOsPerm check if the provide ast node contains a os.PermMode symbol
func isOsPerm(n ast.Node) bool {
	if node, ok := n.(*ast.SelectorExpr); ok {
		if identX, ok := node.X.(*ast.Ident); ok {
			if identX.Name == "os" && node.Sel != nil && node.Sel.Name == "ModePerm" {
				return true
			}
		}
	}
	return false
}

// NewWritePerms creates a rule to detect file Writes with bad permissions.
func NewWritePerms(id string, conf gosec.Config) (gosec.Rule, []ast.Node) {
	mode := getConfiguredMode(conf, id, 0o600)
	return &filePermissions{
		mode:     mode,
		pkgs:     []string{"io/ioutil", "os"},
		calls:    []string{"WriteFile"},
		methods:  []string{"(*os.Root).WriteFile"},
		MetaData: issue.NewMetaData(id, fmt.Sprintf("Expect WriteFile permissions to be %#o or less", mode), issue.Medium, issue.High),
	}, []ast.Node{(*ast.CallExpr)(nil)}
}

// NewFilePerms creates a rule to detect file creation with a more permissive than configured
// permission mask.
func NewFilePerms(id string, conf gosec.Config) (gosec.Rule, []ast.Node) {
	mode := getConfiguredMode(conf, id, 0o600)
	return &filePermissions{
		mode:     mode,
		pkgs:     []string{"os"},
		calls:    []string{"OpenFile", "Chmod"},
		methods:  []string{"(*os.File).Chmod", "(*os.Root).OpenFile", "(*os.Root).Chmod"},
		MetaData: issue.NewMetaData(id, fmt.Sprintf("Expect file permissions to be %#o or less", mode), issue.Medium, issue.High),
	}, []ast.Node{(*ast.CallExpr)(nil)}
}

// NewMkdirPerms creates a rule to detect directory creation with more permissive than
// configured permission mask.
func NewMkdirPerms(id string, conf gosec.Config) (gosec.Rule, []ast.Node) {
	mode := getConfiguredMode(conf, id, 0o750)
	return &filePermissions{
		mode:     mode,
		pkgs:     []string{"os"},
		calls:    []string{"Mkdir", "MkdirAll"},
		methods:  []string{"(*os.Root).Mkdir", "(*os.Root).MkdirAll"},
		MetaData: issue.NewMetaData(id, fmt.Sprintf("Expect directory permissions to be %#o or less", mode), issue.Medium, issue.High),
	}, []ast.Node{(*ast.CallExpr)(nil)}
}

type osCreatePermissions struct {
	issue.MetaData
	mode    int64
	pkgs    []string
	calls   []string
	methods []string
}

const defaultOsCreateMode = 0o666

// Match checks if the rule is matched.
func (r *osCreatePermissions) Match(n ast.Node, c *gosec.Context) (*issue.Issue, error) {
	for _, pkg := range r.pkgs {
		if _, matched := gosec.MatchCallByPackage(n, c, pkg, r.calls...); matched {
			if !modeIsSubset(defaultOsCreateMode, r.mode) {
				return c.NewIssue(n, r.ID(), r.What, r.Severity, r.Confidence), nil
			}
		}
	}
	if _, matched := matchMethod(n, c, r.methods...); matched {
		if !modeIsSubset(defaultOsCreateMode, r.mode) {
			return c.NewIssue(n, r.ID(), r.What, r.Severity, r.Confidence), nil
		}
	}
	return nil, nil
}

// NewOsCreatePerms creates a rule to detect file creation with a more permissive than configured
// permission mask.
func NewOsCreatePerms(id string, conf gosec.Config) (gosec.Rule, []ast.Node) {
	mode := getConfiguredMode(conf, id, 0o666)
	return &osCreatePermissions{
		mode:    mode,
		pkgs:    []string{"os"},
		calls:   []string{"Create"},
		methods: []string{"(*os.Root).Create"},
		MetaData: issue.NewMetaData(id, fmt.Sprintf("Expect file permissions to be %#o or less but os.Create used with default permissions %#o",
			mode, defaultOsCreateMode), issue.Medium, issue.High),
	}, []ast.Node{(*ast.CallExpr)(nil)}
}
