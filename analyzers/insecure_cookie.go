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
	"go/token"
	"go/types"
	"slices"
	"strconv"
	"strings"

	"golang.org/x/tools/go/analysis"
	"golang.org/x/tools/go/analysis/passes/buildssa"
	"golang.org/x/tools/go/ssa"

	"github.com/securego/gosec/v2/internal/ssautil"
	"github.com/securego/gosec/v2/issue"
)

func newInsecureCookieAnalyzer(id string, description string) *analysis.Analyzer {
	return &analysis.Analyzer{
		Name:     id,
		Doc:      description,
		Run:      runInsecureCookieAnalysis,
		Requires: []*analysis.Analyzer{buildssa.Analyzer},
	}
}

// cookiePath names a memory location by the value it is reached from and the
// fields, constant indexes and dereferences ("*") that lead to it. Each access
// to a field is its own SSA value, and the path is what they have in common.
type cookiePath struct {
	base ssa.Value
	path string
}

// cookieState tracks the security-relevant fields set on a single http.Cookie.
type cookieState struct {
	pos token.Pos
	// The last constant value each attribute was set to.
	secure       bool
	httpOnly     bool
	sameSiteSafe bool // SameSiteStrictMode (3) or SameSiteLaxMode (2)
	// unsafeStore is set when an attribute was given a value that is not known
	// to be safe.
	unsafeStore bool
}

type insecureCookieState struct {
	*BaseAnalyzerState
	cookies     map[cookiePath]*cookieState
	issuesByPos map[token.Pos]*issue.Issue
	// assigned holds the cookies that each location was assigned, as a pointer
	// or as a composite literal.
	assigned map[cookiePath][]ssa.Value
	// copied holds the locations that were assigned a struct or an array from
	// elsewhere, so that not all of their fields are set by the code that is seen.
	copied map[cookiePath]bool
}

func newInsecureCookieState(pass *analysis.Pass) *insecureCookieState {
	return &insecureCookieState{
		BaseAnalyzerState: NewBaseState(pass),
		cookies:           make(map[cookiePath]*cookieState),
		issuesByPos:       make(map[token.Pos]*issue.Issue),
		assigned:          make(map[cookiePath][]ssa.Value),
		copied:            make(map[cookiePath]bool),
	}
}

func runInsecureCookieAnalysis(pass *analysis.Pass) (any, error) {
	ssaResult, err := ssautil.GetSSAResult(pass)
	if err != nil {
		return nil, err
	}

	state := newInsecureCookieState(pass)
	defer state.Release()

	funcs := collectAnalyzerFunctions(ssaResult.SSA.SrcFuncs)
	if len(funcs) == 0 {
		return nil, nil
	}

	// Phase 1: Collect the stores that set a cookie field, and the other stores,
	// which tell what cookie a pointer refers to.
	var fieldStores, otherStores []*ssa.Store
	TraverseSSA(funcs, func(_ *ssa.BasicBlock, instr ssa.Instruction) {
		store, ok := instr.(*ssa.Store)
		if !ok {
			return
		}
		if fieldAddr, ok := store.Addr.(*ssa.FieldAddr); ok && isHTTPCookiePointerType(fieldAddr.X.Type()) {
			fieldStores = append(fieldStores, store)
			return
		}
		otherStores = append(otherStores, store)
	})
	if len(fieldStores) == 0 {
		return nil, nil
	}
	for _, store := range otherStores {
		state.trackAssignment(store)
	}
	for _, store := range fieldStores {
		state.trackCookieFieldStore(store)
	}

	// Phase 2: Report cookies missing secure attributes.
	state.reportInsecureCookies()

	if len(state.issuesByPos) == 0 {
		return nil, nil
	}

	issues := make([]*issue.Issue, 0, len(state.issuesByPos))
	for _, i := range state.issuesByPos {
		issues = append(issues, i)
	}
	return issues, nil
}

// trackAssignment records a store of a cookie pointer, or of a whole struct or
// array that may hold a cookie.
func (s *insecureCookieState) trackAssignment(store *ssa.Store) {
	loc := cookieLocation(store.Addr)
	if isHTTPCookiePointerType(store.Val.Type()) {
		s.assigned[loc] = append(s.assigned[loc], store.Val)
		return
	}
	if literal := cookieLiteral(store.Val); literal != nil {
		s.assigned[loc] = append(s.assigned[loc], literal)
		return
	}
	if _, ok := store.Val.(*ssa.Const); ok {
		return
	}
	switch store.Val.Type().Underlying().(type) {
	case *types.Struct, *types.Array:
		s.copied[loc] = true
	}
}

// cookieLiteral returns the temporary variable that holds v when v is the value
// of an http.Cookie composite literal.
func cookieLiteral(v ssa.Value) ssa.Value {
	load, ok := v.(*ssa.UnOp)
	if !ok || load.Op != token.MUL {
		return nil
	}
	alloc, ok := load.X.(*ssa.Alloc)
	if !ok || alloc.Comment != "complit" || !isHTTPCookiePointerType(alloc.Type()) {
		return nil
	}
	return alloc
}

func (s *insecureCookieState) trackCookieFieldStore(store *ssa.Store) {
	fieldAddr, ok := store.Addr.(*ssa.FieldAddr)
	if !ok {
		return
	}

	fieldName, ok := httpCookieFieldName(fieldAddr)
	if !ok {
		return
	}

	cookies, exact := s.resolveCookies(fieldAddr.X, make(map[ssa.Value]bool))
	for _, cookie := range cookies {
		cs := s.getOrCreateCookieState(cookie, fieldAddr)
		switch fieldName {
		case "Secure":
			b, known := cookieBoolValue(store.Val)
			cs.set(&cs.secure, b, known, exact)
		case "HttpOnly":
			b, known := cookieBoolValue(store.Val)
			cs.set(&cs.httpOnly, b, known, exact)
		case "SameSite":
			// http.SameSiteLaxMode = 2, http.SameSiteStrictMode = 3
			val, known := GetConstantInt64(store.Val)
			cs.set(&cs.sameSiteSafe, val == 2 || val == 3, known, exact)
		}
	}
}

// set records a store to an attribute. A value that is not constant leaves the
// last constant in place, and so does a safe value that may have been set on
// another cookie.
func (cs *cookieState) set(attribute *bool, safe, known, exact bool) {
	if known && (exact || !safe) {
		*attribute = safe
	}
	if !known || !safe {
		cs.unsafeStore = true
	}
}

// cookieBoolValue resolves boolean constants through logical negations.
// Other expressions remain unknown rather than being assumed safe.
func cookieBoolValue(v ssa.Value) (bool, bool) {
	negated := false
	for depth := 0; depth < MaxDepth; depth++ {
		if b, ok := boolConstValue(v); ok {
			return b != negated, true
		}
		unary, ok := v.(*ssa.UnOp)
		if !ok || unary.Op != token.NOT {
			break
		}
		negated = !negated
		v = unary.X
	}
	return false, false
}

func (s *insecureCookieState) getOrCreateCookieState(cookie ssa.Value, fieldAddr *ssa.FieldAddr) *cookieState {
	loc := cookieLocation(cookie)
	if cs, ok := s.cookies[loc]; ok {
		return cs
	}
	cs := &cookieState{pos: cookie.Pos()}
	if cs.pos == token.NoPos {
		cs.pos = fieldAddr.Pos()
	}
	s.cookies[loc] = cs
	return cs
}

func (s *insecureCookieState) reportInsecureCookies() {
	for loc, cs := range s.cookies {
		insecure := cs.unsafeStore
		if s.startsWithoutAttributes(loc) {
			insecure = !cs.secure || !cs.httpOnly || !cs.sameSiteSafe
		}
		if insecure {
			s.addIssue(cs.pos, "http.Cookie missing or has insecure Secure, HttpOnly, or SameSite attribute")
		}
	}
}

// startsWithoutAttributes reports whether the cookie at loc is known to have no
// security attribute until the code sets one. The attributes of a cookie that
// was copied, or that comes from a caller, a call or a field, may have been set
// where they are not seen.
func (s *insecureCookieState) startsWithoutAttributes(loc cookiePath) bool {
	if _, ok := loc.base.(*ssa.Alloc); !ok || strings.Contains(loc.path, "*") {
		return false
	}
	for copied := range s.copied {
		if copied.base == loc.base && strings.HasPrefix(loc.path, copied.path) {
			return false
		}
	}
	return true
}

func (s *insecureCookieState) addIssue(pos token.Pos, msg string) {
	if pos == token.NoPos {
		return
	}
	if _, exists := s.issuesByPos[pos]; exists {
		return
	}
	s.issuesByPos[pos] = newIssue(s.Pass, msg, pos, issue.Medium, issue.High)
}

// isHTTPCookiePointerType returns true if t is *net/http.Cookie.
func isHTTPCookiePointerType(t types.Type) bool {
	ptr, ok := t.(*types.Pointer)
	if !ok {
		return false
	}
	named, ok := ptr.Elem().(*types.Named)
	if !ok {
		return false
	}
	obj := named.Obj()
	if obj == nil || obj.Name() != "Cookie" {
		return false
	}
	pkg := obj.Pkg()
	return pkg != nil && pkg.Path() == "net/http"
}

// httpCookieFieldName returns the field name for a FieldAddr on *http.Cookie.
func httpCookieFieldName(fieldAddr *ssa.FieldAddr) (string, bool) {
	if fieldAddr == nil {
		return "", false
	}
	t := fieldAddr.X.Type()
	if ptr, ok := t.(*types.Pointer); ok {
		t = ptr.Elem()
	}
	named, ok := t.(*types.Named)
	if !ok {
		return "", false
	}
	if named.Obj() == nil || named.Obj().Pkg() == nil ||
		named.Obj().Pkg().Path() != "net/http" || named.Obj().Name() != "Cookie" {
		return "", false
	}
	st, ok := named.Underlying().(*types.Struct)
	if !ok || fieldAddr.Field >= st.NumFields() {
		return "", false
	}
	return st.Field(fieldAddr.Field).Name(), true
}

// resolveCookies returns the cookies that the pointer v can point to. The result
// is not exact when more than one cookie was assigned to the location that v
// refers to, because the one that is left there is not known.
func (s *insecureCookieState) resolveCookies(v ssa.Value, visited map[ssa.Value]bool) (cookies []ssa.Value, exact bool) {
	if visited[v] || isNilValue(v) {
		return nil, true
	}
	visited[v] = true

	exact = true
	var sources []ssa.Value
	switch value := v.(type) {
	case *ssa.Phi:
		sources = value.Edges
	case *ssa.UnOp:
		sources = s.assigned[cookieLocation(value.X)]
		exact = len(sources) == 1
	}
	if len(sources) == 0 {
		loc := cookieLocation(v)
		sources = s.assigned[loc]
		exact = len(sources) == 1 && !s.copied[loc]
	}
	if len(sources) == 0 {
		return []ssa.Value{v}, true
	}
	for _, source := range sources {
		resolved, sourceExact := s.resolveCookies(source, visited)
		cookies = append(cookies, resolved...)
		exact = exact && sourceExact
	}
	return cookies, exact
}

// cookieLocation returns the location that the address v refers to.
func cookieLocation(v ssa.Value) cookiePath {
	var loc cookiePath
	switch value := v.(type) {
	case *ssa.FieldAddr:
		loc = cookieLocation(value.X)
		loc.path += "." + strconv.Itoa(value.Field) + "/"
		return loc
	case *ssa.IndexAddr:
		if index, ok := GetConstantInt64(value.Index); ok {
			loc = cookieLocation(value.X)
			loc.path += "[" + strconv.FormatInt(index, 10) + "]"
			return loc
		}
	case *ssa.Slice:
		if value.Low == nil {
			return cookieLocation(value.X)
		}
	case *ssa.UnOp:
		if value.Op == token.MUL {
			loc = cookieLocation(value.X)
			loc.path += "*"
			return loc
		}
	case *ssa.FreeVar:
		if binding := closureBinding(value); binding != nil {
			return cookieLocation(binding)
		}
	}
	return cookiePath{base: v}
}

// closureBinding returns the variable that a closure captures as freeVar.
func closureBinding(freeVar *ssa.FreeVar) ssa.Value {
	closure := freeVar.Parent()
	refs := closure.Referrers()
	if refs == nil {
		return nil
	}
	index := slices.Index(closure.FreeVars, freeVar)
	for _, ref := range *refs {
		if site, ok := ref.(*ssa.MakeClosure); ok && index >= 0 && index < len(site.Bindings) {
			return site.Bindings[index]
		}
	}
	return nil
}
