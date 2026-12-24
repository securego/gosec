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
	"go/token"
	"go/types"
	"regexp"

	"github.com/securego/gosec/v2"
	"github.com/securego/gosec/v2/issue"
)

type sqlStatement struct {
	issue.MetaData
	gosec.CallList

	// Contains a list of patterns which must all match for the rule to match.
	patterns []*regexp.Regexp
}

var sqlCallIdents = map[string]map[string]int{
	"*database/sql.Conn": {
		"ExecContext":     1,
		"QueryContext":    1,
		"QueryRowContext": 1,
		"PrepareContext":  1,
	},
	"*database/sql.DB": {
		"Exec":            0,
		"ExecContext":     1,
		"Query":           0,
		"QueryContext":    1,
		"QueryRow":        0,
		"QueryRowContext": 1,
		"Prepare":         0,
		"PrepareContext":  1,
	},
	"*database/sql.Tx": {
		"Exec":            0,
		"ExecContext":     1,
		"Query":           0,
		"QueryContext":    1,
		"QueryRow":        0,
		"QueryRowContext": 1,
		"Prepare":         0,
		"PrepareContext":  1,
	},
}

var (
	sqlRegexp       = regexp.MustCompile("(?i)(SELECT|DELETE|INSERT|UPDATE|INTO|FROM|WHERE)( |\n|\r|\t)")
	sqlFormatRegexp = regexp.MustCompile("%[^bdoxXfFp]")
)

// findQueryArg locates the argument taking raw SQL.
func findQueryArg(call *ast.CallExpr, ctx *gosec.Context) (ast.Expr, error) {
	typeName, fnName, err := gosec.GetCallInfo(call, ctx)
	if err != nil {
		return nil, err
	}

	if methods, ok := sqlCallIdents[typeName]; ok {
		if i, ok := methods[fnName]; ok && i < len(call.Args) {
			return call.Args[i], nil
		}
	}

	return nil, fmt.Errorf("SQL argument index not found for %s.%s", typeName, fnName)
}

// MatchPatterns checks if the string matches all required SQL patterns.
func (s *sqlStatement) MatchPatterns(str string) bool {
	for _, pattern := range s.patterns {
		if !gosec.RegexMatchWithCache(pattern, str) {
			return false
		}
	}
	return true
}

// isSafeFormatting reports whether node is a fmt.Sprintf call that cannot
// carry attacker-controlled text into the query: its format string is a
// compile-time constant using only the verbs G201 already treats as safe (see
// sqlFormatRegexp), and every argument is a compile-time constant or a plain
// number or boolean. This is the usual way to build numbered placeholders,
// e.g. query += fmt.Sprintf(" LIMIT $%d", argCount).
//
// The checks rely on the type checker rather than on TryResolve, which looks
// only at a variable's declaration and so misses a later reassignment. The
// argument types matter because fmt prints a string passed to %d, and any
// argument left over after the format, verbatim inside a %!verb(...) marker,
// and because a type with its own Format method decides what gets printed.
func isSafeFormatting(node ast.Node, ctx *gosec.Context) bool {
	expr, ok := node.(ast.Expr)
	if !ok || ctx.Info == nil {
		return false
	}
	call, ok := ast.Unparen(expr).(*ast.CallExpr)
	if !ok || len(call.Args) == 0 || call.Ellipsis.IsValid() {
		return false
	}
	sel, ok := call.Fun.(*ast.SelectorExpr)
	if !ok {
		return false
	}
	fn, ok := ctx.Info.ObjectOf(sel.Sel).(*types.Func)
	if !ok || fn.Pkg() == nil || fn.Pkg().Path() != "fmt" || fn.Name() != "Sprintf" {
		return false
	}

	format := ctx.Info.Types[call.Args[0]].Value
	if format == nil || format.Kind() != constant.String ||
		gosec.RegexMatchWithCache(sqlFormatRegexp, constant.StringVal(format)) {
		return false
	}

	for _, arg := range call.Args[1:] {
		tv, ok := ctx.Info.Types[arg]
		if !ok || tv.Type == nil {
			return false
		}
		if tv.Value != nil {
			continue
		}
		basic, ok := tv.Type.Underlying().(*types.Basic)
		if !ok || basic.Info()&(types.IsNumeric|types.IsBoolean) == 0 {
			return false
		}
		if types.NewMethodSet(tv.Type).Lookup(nil, "Format") != nil {
			return false
		}
	}
	return true
}

// isSafeConversion reports whether node is a call to a strconv function whose
// result holds only the digits or the truth value of its argument: Itoa,
// FormatBool, or FormatInt and FormatUint in a constant base no higher than 16,
// the highest that G201's safe verbs print. Higher bases can spell arbitrary
// words.
func isSafeConversion(node ast.Node, ctx *gosec.Context) bool {
	call, ok := node.(*ast.CallExpr)
	if !ok || ctx.Info == nil {
		return false
	}

	var name *ast.Ident
	switch fun := call.Fun.(type) {
	case *ast.Ident: // dot import
		name = fun
	case *ast.SelectorExpr:
		name = fun.Sel
	default:
		return false
	}
	fn, ok := ctx.Info.ObjectOf(name).(*types.Func)
	if !ok || fn.Pkg() == nil || fn.Pkg().Path() != "strconv" {
		return false
	}

	switch fn.Name() {
	case "Itoa", "FormatBool":
		return true
	case "FormatInt", "FormatUint":
		// A single argument means both come from one multi-value call.
		if len(call.Args) != 2 {
			return false
		}
		// Code that does not type-check can pass any constant here, and
		// constant.Compare panics on values it cannot order.
		base := ctx.Info.Types[call.Args[1]].Value
		return base != nil && base.Kind() == constant.Int &&
			constant.Compare(base, token.LEQ, constant.MakeInt64(16))
	}
	return false
}

// isSafeOperand reports whether a concatenated operand is free of injection
// risk: it resolves to a constant, or it is safe text.
func isSafeOperand(node ast.Node, ctx *gosec.Context) bool {
	return gosec.TryResolve(node, ctx) || isSafeText(node, ctx)
}

// isSafeText reports whether node is a constant, a safe formatting or
// conversion call, or a concatenation of these, optionally parenthesized. It
// relies on the type checker alone: a variable is not safe text, so looking
// inside parentheses or a concatenation cannot accept one that TryResolve
// would have judged by its declaration only.
func isSafeText(node ast.Node, ctx *gosec.Context) bool {
	expr, ok := node.(ast.Expr)
	if !ok || ctx.Info == nil {
		return false
	}
	expr = ast.Unparen(expr)
	if ctx.Info.Types[expr].Value != nil {
		return true
	}
	if be, ok := expr.(*ast.BinaryExpr); ok {
		return isSafeText(be.X, ctx) && isSafeText(be.Y, ctx)
	}
	return isSafeFormatting(expr, ctx) || isSafeConversion(expr, ctx)
}

type sqlStrConcat struct {
	sqlStatement
}

// findInjectionInBranch walks through a set of expressions and returns the first
// binary expression containing a potential injection (non-constant operand).
// This method assumes the branch already contains SQL syntax.
func (s *sqlStrConcat) findInjectionInBranch(ctx *gosec.Context, branch []ast.Expr) *ast.BinaryExpr {
	for _, node := range branch {
		be, ok := node.(*ast.BinaryExpr)
		if !ok {
			continue
		}

		for _, op := range gosec.GetBinaryExprOperands(be) {
			if isSafeOperand(op, ctx) {
				continue
			}
			return be
		}
	}
	return nil
}

// checkQuery verifies if the query parameter involves risky string concatenation.
func (s *sqlStrConcat) checkQuery(call *ast.CallExpr, ctx *gosec.Context) (*issue.Issue, error) {
	query, err := findQueryArg(call, ctx)
	if err != nil {
		return nil, err
	}

	// Direct binary concatenation (e.g., "SELECT ..." + tainted)
	if be, ok := ast.Unparen(query).(*ast.BinaryExpr); ok {
		operands := gosec.GetBinaryExprOperands(be)
		// The leading operand may be a literal, a named constant or a
		// parenthesized form of either; the type checker knows the
		// constant string value in every case.
		start, _ := operands[0].(ast.Expr)
		if tv := ctx.Info.Types[ast.Unparen(start)]; tv.Value != nil &&
			tv.Value.Kind() == constant.String {
			if str := constant.StringVal(tv.Value); s.MatchPatterns(str) {
				for _, op := range operands[1:] {
					if isSafeOperand(op, ctx) {
						continue
					}
					return ctx.NewIssue(be, s.ID(), s.What, s.Severity, s.Confidence), nil
				}
			}
		}
		return nil, nil
	}

	// Must be an identifier to continue (e.g., var query = ...; query += ...)
	ident, ok := query.(*ast.Ident)
	if !ok {
		return nil, nil
	}

	v, ok := ctx.Info.ObjectOf(ident).(*types.Var)
	if !ok {
		return nil, nil
	}

	// Determine search scope (package-level or local)
	isPkgLevel := ctx.Pkg != nil && v.Parent() == ctx.Pkg.Scope()

	var filesToSearch []*ast.File
	if isPkgLevel {
		filesToSearch = ctx.PkgFiles
	} else {
		callFile := gosec.ContainingFile(call, ctx)
		if callFile == nil {
			return nil, nil
		}
		filesToSearch = []*ast.File{callFile}
	}

	// Find the defining declaration and check for SQL patterns / initial risky concatenation
	declRHS := []ast.Expr{}
	foundDecl := false

	// Determine the file containing the variable's defining position
	var declFile *ast.File
	if ctx.FileSet != nil {
		if posFile := ctx.FileSet.File(v.Pos()); posFile != nil {
			targetName := posFile.Name()
			for _, f := range filesToSearch {
				if fileInfo := ctx.FileSet.File(f.Pos()); fileInfo != nil && fileInfo.Name() == targetName {
					declFile = f
					break
				}
			}
		}
	}

	if declFile != nil {
		ast.Inspect(declFile, func(n ast.Node) bool {
			switch d := n.(type) {
			case *ast.ValueSpec:
				for _, name := range d.Names {
					if name.Pos() == v.Pos() && ctx.Info.ObjectOf(name) == v {
						declRHS = d.Values
						foundDecl = true
						return false // Stop inspection
					}
				}
			case *ast.AssignStmt:
				if d.Tok == token.DEFINE { // Only short variable declarations define new vars
					for _, lhs := range d.Lhs {
						if id, ok := lhs.(*ast.Ident); ok && id.Pos() == v.Pos() && ctx.Info.ObjectOf(id) == v {
							declRHS = d.Rhs
							foundDecl = true
							return false // Stop inspection
						}
					}
				}
			}
			return true
		})
	}

	if foundDecl {
		// Check for SQL patterns in initial values
		hasSQLPattern := false
		for _, val := range declRHS {
			if str, err := gosec.GetStringRecursive(val); err == nil && s.MatchPatterns(str) {
				hasSQLPattern = true
				break
			}
		}

		// Check for risky initial concatenation
		if inj := s.findInjectionInBranch(ctx, declRHS); inj != nil {
			return ctx.NewIssue(inj, s.ID(), s.What, s.Severity, s.Confidence), nil
		}

		if !hasSQLPattern {
			return nil, nil
		}
	} else {
		// No defining declaration found → assume not SQL-related
		return nil, nil
	}

	// Check for risky mutations (query += tainted or query = query + tainted)
	for _, f := range filesToSearch {
		var found *ast.AssignStmt
		ast.Inspect(f, func(n ast.Node) bool {
			assign, ok := n.(*ast.AssignStmt)
			if !ok || len(assign.Lhs) != 1 || len(assign.Rhs) != 1 {
				return true
			}
			lIdent, ok := assign.Lhs[0].(*ast.Ident)
			if !ok || ctx.Info.ObjectOf(lIdent) != v {
				return true
			}

			var appended ast.Expr
			switch assign.Tok {
			case token.ADD_ASSIGN:
				appended = assign.Rhs[0]
			case token.ASSIGN:
				be, ok := assign.Rhs[0].(*ast.BinaryExpr)
				if !ok || be.Op != token.ADD {
					return true
				}
				left, ok := be.X.(*ast.Ident)
				if !ok || ctx.Info.ObjectOf(left) != v {
					return true
				}
				appended = be.Y
			default:
				return true
			}

			if !isSafeOperand(appended, ctx) {
				found = assign
				return false
			}
			return true
		})
		if found != nil {
			return ctx.NewIssue(found, s.ID(), s.What, s.Severity, s.Confidence), nil
		}
	}

	return nil, nil
}

// Match looks for SQL execution calls and checks for concatenation issues.
func (s *sqlStrConcat) Match(n ast.Node, ctx *gosec.Context) (*issue.Issue, error) {
	if call, ok := n.(*ast.CallExpr); ok && s.ContainsCallExpr(call, ctx) != nil {
		return s.checkQuery(call, ctx)
	}
	return nil, nil
}

// NewSQLStrConcat creates a rule for detecting SQL string concatenation.
func NewSQLStrConcat(id string, _ gosec.Config) (gosec.Rule, []ast.Node) {
	rule := &sqlStrConcat{
		sqlStatement: sqlStatement{
			patterns: []*regexp.Regexp{
				sqlRegexp,
			},
			MetaData: issue.NewMetaData(id, "SQL string concatenation", issue.Medium, issue.High),
			CallList: gosec.NewCallList(),
		},
	}

	for typ, methods := range sqlCallIdents {
		for method := range methods {
			rule.Add(typ, method)
		}
	}
	return rule, []ast.Node{(*ast.CallExpr)(nil)}
}

type sqlStrFormat struct {
	gosec.CallList
	sqlStatement
	fmtCalls      gosec.CallList
	noIssue       gosec.CallList
	noIssueQuoted gosec.CallList
}

// checkQuery verifies if the query parameter involves risky formatting.
func (s *sqlStrFormat) checkQuery(call *ast.CallExpr, ctx *gosec.Context) (*issue.Issue, error) {
	query, err := findQueryArg(call, ctx)
	if err != nil {
		return nil, err
	}

	// Direct formatting call (e.g., db.Query(fmt.Sprintf("SELECT ...", tainted)))
	if fmtCall, ok := ast.Unparen(query).(*ast.CallExpr); ok {
		return s.checkFormatting(fmtCall, ctx), nil
	}

	// Must be a variable identifier (declared with := or var)
	ident, ok := query.(*ast.Ident)
	if !ok {
		return nil, nil
	}

	v, ok := ctx.Info.ObjectOf(ident).(*types.Var)
	if !ok {
		return nil, nil
	}

	// Determine search scope (package-level or local)
	isPkgLevel := ctx.Pkg != nil && v.Parent() == ctx.Pkg.Scope()

	var filesToSearch []*ast.File
	if isPkgLevel {
		filesToSearch = ctx.PkgFiles
	} else {
		callFile := gosec.ContainingFile(call, ctx)
		if callFile == nil {
			return nil, nil
		}
		filesToSearch = []*ast.File{callFile}
	}

	// Determine the file containing the variable's defining position
	var declFile *ast.File
	if ctx.FileSet != nil {
		if posFile := ctx.FileSet.File(v.Pos()); posFile != nil {
			targetName := posFile.Name()
			for _, f := range filesToSearch {
				if fileInfo := ctx.FileSet.File(f.Pos()); fileInfo != nil && fileInfo.Name() == targetName {
					declFile = f
					break
				}
			}
		}
	}
	if declFile == nil {
		return nil, nil
	}

	// Find the defining declaration (query := fmt.Sprintf(...) or var query = fmt.Sprintf(...))
	var foundIssue *issue.Issue
	ast.Inspect(declFile, func(n ast.Node) bool {
		switch d := n.(type) {
		case *ast.ValueSpec:
			for i, name := range d.Names {
				if name.Pos() == v.Pos() && ctx.Info.ObjectOf(name) == v {
					values := d.Values
					if len(d.Values) == len(d.Names) {
						values = d.Values[i : i+1]
					}
					for _, expr := range values {
						if expr == nil {
							continue
						}
						if iss := s.checkFormatting(expr, ctx); iss != nil {
							foundIssue = iss
							return false // Stop entire inspection
						}
					}
					return false // Declaration found and processed
				}
			}
		case *ast.AssignStmt:
			if d.Tok != token.DEFINE {
				return true
			}
			// Find the LHS identifier that defines this variable
			for i, lhs := range d.Lhs {
				if defIdent, ok := lhs.(*ast.Ident); ok &&
					defIdent.Pos() == v.Pos() && ctx.Info.ObjectOf(defIdent) == v {
					values := d.Rhs
					if len(d.Rhs) == len(d.Lhs) {
						values = d.Rhs[i : i+1]
					}
					for _, expr := range values {
						if expr == nil {
							continue
						}
						if iss := s.checkFormatting(expr, ctx); iss != nil {
							foundIssue = iss
							return false // Stop entire inspection
						}
					}
					return false // Declaration found and processed
				}
			}
		}
		return true
	})

	return foundIssue, nil
}

// formatString returns the format string passed to a formatting call. The
// type checker already knows the value of a constant format, including one
// built by concatenating other constants, which ConcatString cannot resolve.
func formatString(expr ast.Expr, ctx *gosec.Context) (string, bool) {
	if ctx.Info != nil {
		if tv := ctx.Info.Types[expr]; tv.Value != nil && tv.Value.Kind() == constant.String {
			return constant.StringVal(tv.Value), true
		}
	}
	return gosec.ConcatString(expr, ctx)
}

// isSafeSprintArg reports whether an argument to fmt.Sprint or
// fmt.Sprintln cannot inject SQL syntax into the resulting string.
// Quoted identifiers, constants and other resolvable values, safe
// conversions and safe text are all fine, as are plain numeric and
// boolean values, which render without any quoting characters.
// Numeric or boolean types with String, Error or Format methods are
// not safe, because Sprint would call those methods instead.
func (s *sqlStrFormat) isSafeSprintArg(arg ast.Expr, ctx *gosec.Context) bool {
	if s.noIssueQuoted.ContainsPkgCallExpr(arg, ctx, true) != nil ||
		gosec.TryResolve(arg, ctx) || isSafeConversion(arg, ctx) ||
		isSafeText(arg, ctx) {
		return true
	}
	if ctx.Info == nil {
		return false
	}
	tv, ok := ctx.Info.Types[arg]
	if !ok || tv.Type == nil {
		return false
	}
	basic, ok := tv.Type.Underlying().(*types.Basic)
	if !ok || basic.Info()&(types.IsNumeric|types.IsBoolean) == 0 {
		return false
	}
	methods := types.NewMethodSet(tv.Type)
	return methods.Lookup(nil, "String") == nil &&
		methods.Lookup(nil, "Error") == nil &&
		methods.Lookup(nil, "Format") == nil
}

// checkSprint handles fmt.Sprint and fmt.Sprintln, which take no
// format string and therefore have no % verb for checkFormatting to
// inspect. A call is flagged when one of its constant arguments
// contains SQL and another argument is not known to be safe.
func (s *sqlStrFormat) checkSprint(node *ast.CallExpr, ctx *gosec.Context) *issue.Issue {
	hasSQL := false
	hasUnsafe := false
	for _, arg := range node.Args {
		if str, ok := formatString(arg, ctx); ok &&
			gosec.RegexMatchWithCache(sqlRegexp, str) {
			hasSQL = true
		}
		if !s.isSafeSprintArg(arg, ctx) {
			hasUnsafe = true
		}
	}
	if hasSQL && hasUnsafe {
		return ctx.NewIssue(node, s.ID(), s.What, s.Severity, s.Confidence)
	}
	return nil
}

// formattingCall resolves dot imports by object identity instead of looking up a package alias.
func (s *sqlStrFormat) formattingCall(n ast.Node, ctx *gosec.Context) *ast.CallExpr {
	call, ok := n.(*ast.CallExpr)
	if !ok {
		return nil
	}
	if id, ok := call.Fun.(*ast.Ident); ok && ctx.Info != nil {
		fn, ok := ctx.Info.ObjectOf(id).(*types.Func)
		if ok && fn.Pkg() != nil && s.fmtCalls.Contains(fn.Pkg().Path(), fn.Name()) {
			return call
		}
		return nil
	}
	return s.fmtCalls.ContainsPkgCallExpr(call, ctx, false)
}

// checkFormatting checks if a formatting call builds a risky SQL query.
func (s *sqlStrFormat) checkFormatting(n ast.Node, ctx *gosec.Context) *issue.Issue {
	// argIndex changes the function argument which gets matched to the regex
	argIndex := 0
	// Code that does not compile can call fmt.Fprintf with too few arguments.
	if node := s.formattingCall(n, ctx); node != nil && len(node.Args) > 0 {
		var name string
		switch fn := node.Fun.(type) {
		case *ast.SelectorExpr:
			name = fn.Sel.Name
		case *ast.Ident:
			name = fn.Name
		}
		switch name {
		case "Sprint", "Sprintln":
			return s.checkSprint(node, ctx)
		case "Fprintf":
			// if os.Stderr or os.Stdout is in Arg[0], mark as no issue
			if arg, ok := node.Args[0].(*ast.SelectorExpr); ok {
				if ident, ok := arg.X.(*ast.Ident); ok && s.noIssue.Contains(ident.Name, arg.Sel.Name) {
					return nil
				}
			}
			// the function is Fprintf so set argIndex = 1
			argIndex = 1
		}

		// no formatter
		if len(node.Args) <= argIndex {
			return nil
		}

		formatter, ok := formatString(node.Args[argIndex], ctx)
		if !ok || formatter == "" {
			return nil
		}

		// If all formatter args are quoted or constant, then the SQL construction is safe
		if argIndex+1 < len(node.Args) {
			allSafe := true
			for _, arg := range node.Args[argIndex+1:] {
				if s.noIssueQuoted.ContainsPkgCallExpr(arg, ctx, true) == nil && !gosec.TryResolve(arg, ctx) && !isSafeConversion(arg, ctx) {
					allSafe = false
					break
				}
			}
			if allSafe {
				return nil
			}
		}

		if s.MatchPatterns(formatter) {
			return ctx.NewIssue(n, s.ID(), s.What, s.Severity, s.Confidence)
		}
	}
	return nil
}

// Match looks for SQL calls involving formatted strings.
func (s *sqlStrFormat) Match(n ast.Node, ctx *gosec.Context) (*issue.Issue, error) {
	if call, ok := n.(*ast.CallExpr); ok && s.ContainsCallExpr(call, ctx) != nil {
		return s.checkQuery(call, ctx)
	}
	return nil, nil
}

// NewSQLStrFormat creates a rule for detecting SQL string formatting.
func NewSQLStrFormat(id string, _ gosec.Config) (gosec.Rule, []ast.Node) {
	rule := &sqlStrFormat{
		CallList:      gosec.NewCallList(),
		fmtCalls:      gosec.NewCallList(),
		noIssue:       gosec.NewCallList(),
		noIssueQuoted: gosec.NewCallList(),
		sqlStatement: sqlStatement{
			patterns: []*regexp.Regexp{
				sqlRegexp,
				sqlFormatRegexp,
			},
			MetaData: issue.NewMetaData(id, "SQL string formatting", issue.Medium, issue.High),
		},
	}
	for typ, methods := range sqlCallIdents {
		for method := range methods {
			rule.Add(typ, method)
		}
	}
	rule.fmtCalls.AddAll("fmt", "Sprint", "Sprintf", "Sprintln", "Fprintf")
	rule.noIssue.AddAll("os", "Stdout", "Stderr")
	rule.noIssueQuoted.Add("github.com/lib/pq", "QuoteIdentifier")
	return rule, []ast.Node{(*ast.CallExpr)(nil)}
}
