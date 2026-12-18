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

	"golang.org/x/tools/go/analysis"
	"golang.org/x/tools/go/analysis/passes/buildssa"
	"golang.org/x/tools/go/ssa"

	"github.com/securego/gosec/v2/internal/ssautil"
	"github.com/securego/gosec/v2/issue"
)

const (
	hmacPackagePath   = "crypto/hmac"
	hmacConstructor   = "crypto/hmac.New"
	hashSumMethod     = "Sum"
	msgHMACComparison = "Comparison of an HMAC digest is not constant-time (use hmac.Equal instead)"
)

// hmacTraceLimit bounds the steps of a single trace: the values that it
// follows and the uses of a variable or of a buffer that it looks at. A trace
// takes a few dozen steps in practice, and the bound keeps the analysis fast
// on a function that derives thousands of values from each other.
const hmacTraceLimit = 1 << 10

// hmacRoundLimit bounds the rounds of the analysis. More than one round is
// only needed when a function that calls itself is on the way of a compared
// value: each round then unrolls that call once more, until nothing changes.
const hmacRoundLimit = 8

// hmacComparisonSinks holds the functions that compare their two arguments in
// a time that depends on where the first difference is. The == and !=
// operators are handled apart from them.
var hmacComparisonSinks = map[string]struct{}{
	"bytes.Equal":       {},
	"bytes.EqualFold":   {},
	"bytes.Compare":     {},
	"strings.EqualFold": {},
	"strings.Compare":   {},
	"slices.Equal":      {},
	"slices.Compare":    {},
	"reflect.DeepEqual": {},
}

// hmacDigestPropagators holds the functions whose result still carries a
// digest that is passed in any of their arguments.
var hmacDigestPropagators = map[string]struct{}{
	"encoding/hex.EncodeToString":                {},
	"encoding/hex.AppendEncode":                  {},
	"(*encoding/base64.Encoding).EncodeToString": {},
	"(*encoding/base64.Encoding).AppendEncode":   {},
	"(*encoding/base32.Encoding).EncodeToString": {},
	"(*encoding/base32.Encoding).AppendEncode":   {},
	"fmt.Sprintf":     {},
	"strings.ToLower": {},
	"strings.ToUpper": {},
	"bytes.Clone":     {},
	"slices.Clone":    {},
}

// hmacBufferWriter gives the positions, in the arguments of a call, of the
// buffer that a function fills and of the value that it writes into it.
type hmacBufferWriter struct {
	buffer int
	source int
}

// hmacBufferWriters holds the functions that write an encoding of an argument
// into a buffer instead of returning it. The receiver of a method is its
// first argument. The copy builtin and the Sum method of a hash are handled
// apart from them.
var hmacBufferWriters = map[string]hmacBufferWriter{
	"encoding/hex.Encode":                {buffer: 0, source: 1},
	"(*encoding/base64.Encoding).Encode": {buffer: 1, source: 2},
	"(*encoding/base32.Encoding).Encode": {buffer: 1, source: 2},
}

// hmacValueKind tells apart the two kinds of values the analyzer follows.
type hmacValueKind uint8

const (
	// hmacHash is a hash.Hash returned by hmac.New.
	hmacHash hmacValueKind = iota
	// hmacDigest is a digest returned by the Sum method of such a hash, or a
	// value computed from one, such as its hex encoding.
	hmacDigest
)

// hmacNode is a value together with the kind it is followed as. The address
// of a local variable stands for the content of that variable.
type hmacNode struct {
	value ssa.Value
	kind  hmacValueKind
}

// hmacParameter is a parameter of a function, followed as a kind.
type hmacParameter struct {
	parameter *ssa.Parameter
	kind      hmacValueKind
}

// hmacOrigin tells where a value comes from. The value is derived from an
// HMAC when found is set, or when an HMAC value is passed for one of the
// parameters, which are left unresolved because they depend on the caller.
type hmacOrigin struct {
	found      bool
	parameters []hmacParameter
}

// equal reports whether both origins are the same. The parameters of an
// origin are distinct, and their order does not matter.
func (o hmacOrigin) equal(other hmacOrigin) bool {
	if o.found != other.found || len(o.parameters) != len(other.parameters) {
		return false
	}
	for _, p := range o.parameters {
		if !slices.Contains(other.parameters, p) {
			return false
		}
	}
	return true
}

// hmacResult identifies a result of a function, followed as a kind.
type hmacResult struct {
	function *ssa.Function
	index    int
	kind     hmacValueKind
}

// hmacComparisonState holds what is known about the analyzed package. Each
// result of a function and each parameter is resolved only once in a round,
// so the cost does not grow with the number of call paths that lead to them.
type hmacComparisonState struct {
	funcs []*ssa.Function
	// results holds the origin of the results of the functions.
	results map[hmacResult]hmacOrigin
	// parameters tells whether a call of the package passes an HMAC value for
	// a parameter.
	parameters map[hmacParameter]bool
	// previousResults and previousParameters hold what the round before
	// resolved, which is what a function that calls itself goes on with.
	previousResults    map[hmacResult]hmacOrigin
	previousParameters map[hmacParameter]bool
	// resolving holds the results and the parameters that are being resolved.
	// The value is set once a recursive call has read the one of the round
	// before.
	resolving map[any]bool
	// stale is set when such a call read a value that the round resolved
	// differently in the end, which takes another round.
	stale bool
	// callSites and closures are built on first use by buildIndex.
	callSites map[*ssa.Function][]ssa.CallInstruction
	closures  map[*ssa.Function]*ssa.MakeClosure
}

func newHMACComparisonAnalyzer(id string, description string) *analysis.Analyzer {
	return &analysis.Analyzer{
		Name:     id,
		Doc:      description,
		Run:      runHMACComparisonAnalysis,
		Requires: []*analysis.Analyzer{buildssa.Analyzer},
	}
}

func runHMACComparisonAnalysis(pass *analysis.Pass) (any, error) {
	ssaResult, err := ssautil.GetSSAResult(pass)
	if err != nil {
		return nil, err
	}

	// A digest is only followed from a call to hmac.New made by the analyzed
	// package, so a package that does not import crypto/hmac is not walked.
	if !importsPackage(ssaResult.SSA.Pkg, hmacPackagePath) {
		return nil, nil
	}

	state := &hmacComparisonState{
		funcs:     ssaResult.SSA.SrcFuncs,
		resolving: make(map[any]bool),
	}

	// A function that calls itself takes its own result, or what is passed
	// for its own parameter, from the round before. The rounds end once no
	// such value has changed, which is after the first one for a package
	// without such a function.
	var comparisons []token.Pos
	for range hmacRoundLimit {
		comparisons = state.findComparisons()
		if !state.stale {
			break
		}
	}

	if len(comparisons) == 0 {
		return nil, nil
	}
	issues := make([]*issue.Issue, 0, len(comparisons))
	for _, pos := range comparisons {
		issues = append(issues, newIssue(pass.Analyzer.Name, msgHMACComparison, pass.Fset, pos, issue.Medium, issue.High))
	}
	return issues, nil
}

// findComparisons runs one round of the analysis and returns the positions of
// the comparisons of an HMAC digest that are not constant-time.
func (s *hmacComparisonState) findComparisons() []token.Pos {
	s.previousResults, s.previousParameters = s.results, s.parameters
	s.results = make(map[hmacResult]hmacOrigin)
	s.parameters = make(map[hmacParameter]bool)
	s.stale = false

	var comparisons []token.Pos
	TraverseSSA(s.funcs, func(_ *ssa.BasicBlock, instr ssa.Instruction) {
		x, y, ok := comparedOperands(instr)
		if ok && instr.Pos() != token.NoPos && s.comparesDigest(x, y) {
			comparisons = append(comparisons, instr.Pos())
		}
	})
	return comparisons
}

// enter marks a result or a parameter as being resolved. It reports false
// when that one is being resolved already, which means that a function calls
// itself: the caller then goes on with the value of the round before.
func (s *hmacComparisonState) enter(key any) bool {
	if _, resolving := s.resolving[key]; resolving {
		s.resolving[key] = true
		return false
	}
	s.resolving[key] = false
	return true
}

// leave ends the resolution of a result or of a parameter. It reports whether
// a recursive call read the value of the round before in the meantime.
func (s *hmacComparisonState) leave(key any) bool {
	read := s.resolving[key]
	delete(s.resolving, key)
	return read
}

// importsPackage reports whether pkg directly imports the package at path.
func importsPackage(pkg *ssa.Package, path string) bool {
	if pkg == nil || pkg.Pkg == nil {
		return false
	}
	for _, imported := range pkg.Pkg.Imports() {
		if imported.Path() == path {
			return true
		}
	}
	return false
}

// comparedOperands returns the two values that instr compares when the
// comparison is not constant-time.
func comparedOperands(instr ssa.Instruction) (ssa.Value, ssa.Value, bool) {
	switch instr := instr.(type) {
	case *ssa.BinOp:
		if (instr.Op == token.EQL || instr.Op == token.NEQ) && comparesContent(instr.X.Type()) {
			return instr.X, instr.Y, true
		}
	case *ssa.Call:
		callee := instr.Call.StaticCallee()
		if callee == nil || len(instr.Call.Args) != 2 {
			return nil, nil, false
		}
		if _, ok := hmacComparisonSinks[functionFullName(callee)]; ok {
			return instr.Call.Args[0], instr.Call.Args[1], true
		}
	}
	return nil, nil, false
}

// comparesContent reports whether the == operator takes a time that depends
// on the content of its operands of type t, which is the case for a string
// and for an array. A type parameter counts as well, because the body of a
// generic function does not tell which type it stands for.
func comparesContent(t types.Type) bool {
	if _, ok := t.(*types.TypeParam); ok {
		return true
	}
	if isString(t) {
		return true
	}
	_, ok := t.Underlying().(*types.Array)
	return ok
}

func isString(t types.Type) bool {
	basic, ok := t.Underlying().(*types.Basic)
	return ok && basic.Info()&types.IsString != 0
}

// isEmptySlice reports whether v is a slice expression of the form x[:0],
// which is also the form of make([]T, 0, n) when n is a constant.
func isEmptySlice(v ssa.Value) bool {
	slice, ok := v.(*ssa.Slice)
	if !ok {
		return false
	}
	high, ok := slice.High.(*ssa.Const)
	return ok && high.Value != nil && high.Int64() == 0
}

// functionFullName returns the qualified name of fn, such as "bytes.Equal" or
// "(*encoding/base64.Encoding).EncodeToString". An instance of a generic
// function has the name of the generic function.
func functionFullName(fn *ssa.Function) string {
	if obj, ok := fn.Object().(*types.Func); ok {
		return obj.FullName()
	}
	return ""
}

// isConstantValue reports whether v is a compile-time constant, possibly
// converted to another type. A digest compared with a constant is not
// reported, because the value it is compared with is not chosen by a caller.
func isConstantValue(v ssa.Value) bool {
	for range MaxDepth {
		if _, ok := v.(*ssa.Const); ok {
			return true
		}
		operand := unchangedOperand(v)
		if operand == nil {
			return false
		}
		v = operand
	}
	return false
}

// unchangedOperand returns the operand whose content v carries over as it is,
// or nil when v is not such a conversion.
func unchangedOperand(v ssa.Value) ssa.Value {
	switch v := v.(type) {
	case *ssa.Convert:
		return v.X
	case *ssa.MultiConvert:
		return v.X
	case *ssa.ChangeType:
		return v.X
	case *ssa.ChangeInterface:
		return v.X
	case *ssa.MakeInterface:
		return v.X
	case *ssa.TypeAssert:
		return v.X
	case *ssa.SliceToArrayPointer:
		return v.X
	}
	return nil
}

// comparesDigest reports whether one of the compared values is derived from
// an HMAC digest while the other one is not a constant.
func (s *hmacComparisonState) comparesDigest(x, y ssa.Value) bool {
	if isConstantValue(x) || isConstantValue(y) {
		return false
	}
	return s.isDigest(x) || s.isDigest(y)
}

func (s *hmacComparisonState) isDigest(v ssa.Value) bool {
	return s.derived(s.originOf(hmacDigest, v))
}

// derived reports whether a value with the given origin is derived from an
// HMAC. The parameters left in the origin belong to functions that the trace
// did not enter through a known call, so any call in the package may supply
// their value.
func (s *hmacComparisonState) derived(origin hmacOrigin) bool {
	if origin.found {
		return true
	}
	return slices.ContainsFunc(origin.parameters, s.passed)
}

// passed reports whether a call in the package passes an HMAC value for a
// parameter.
func (s *hmacComparisonState) passed(p hmacParameter) bool {
	if passed, ok := s.parameters[p]; ok {
		return passed
	}
	previous := s.previousParameters[p]
	if !s.enter(p) {
		// A call that hands the parameter over to its own function.
		return previous
	}

	passed := false
	fn := p.parameter.Parent()
	if index := slices.Index(fn.Params, p.parameter); index >= 0 {
		s.buildIndex()
		for _, site := range s.callSites[fn] {
			args := site.Common().Args
			if index < len(args) && s.derived(s.originOf(p.kind, args[index])) {
				passed = true
				break
			}
		}
	}

	if s.leave(p) && passed != previous {
		s.stale = true
	}
	s.parameters[p] = passed
	return passed
}

// resultOrigin returns the origin of the result at index of fn, in terms of
// the parameters of fn. A function of another package has no body to look
// into. The wrappers that the SSA form puts around a method value or an
// instance of a generic function have one, and they are followed like the
// functions of the package.
func (s *hmacComparisonState) resultOrigin(fn *ssa.Function, index int, kind hmacValueKind) hmacOrigin {
	if len(fn.Blocks) == 0 {
		return hmacOrigin{}
	}
	result := hmacResult{function: fn, index: index, kind: kind}
	if origin, ok := s.results[result]; ok {
		return origin
	}
	previous := s.previousResults[result]
	if !s.enter(result) {
		// A call of the function by itself, directly or through others.
		return previous
	}

	var returned []ssa.Value
	for _, block := range fn.Blocks {
		if len(block.Instrs) == 0 {
			continue
		}
		if ret, ok := block.Instrs[len(block.Instrs)-1].(*ssa.Return); ok && index < len(ret.Results) {
			returned = append(returned, ret.Results[index])
		}
	}
	origin := s.originOf(kind, returned...)

	if s.leave(result) && !origin.equal(previous) {
		s.stale = true
	}
	s.results[result] = origin
	return origin
}

// originOf returns the origin of the given values, which are followed as
// values of the given kind.
func (s *hmacComparisonState) originOf(kind hmacValueKind, values ...ssa.Value) hmacOrigin {
	walk := &hmacWalk{state: s, visited: make(map[hmacNode]struct{})}
	for _, v := range values {
		walk.follow(v, kind)
	}
	for len(walk.pending) > 0 && !walk.origin.found {
		node := walk.pending[len(walk.pending)-1]
		walk.pending = walk.pending[:len(walk.pending)-1]
		walk.visit(node.value, node.kind)
	}
	if walk.origin.found {
		return hmacOrigin{found: true}
	}
	return walk.origin
}

// hmacWalk follows values backwards, from a value to the values it is
// computed from: through the instructions that keep the content of their
// operands, the local variables, the buffers and the results of the functions
// of the package. It stops at the parameters, and after hmacTraceLimit steps.
type hmacWalk struct {
	state   *hmacComparisonState
	origin  hmacOrigin
	pending []hmacNode
	visited map[hmacNode]struct{}
	steps   int
}

// step counts a step of the trace and reports whether the trace is still
// within its limit.
func (w *hmacWalk) step() bool {
	w.steps++
	return w.steps <= hmacTraceLimit
}

// follow queues v, unless it was already followed as a value of that kind.
func (w *hmacWalk) follow(v ssa.Value, kind hmacValueKind) {
	if v == nil || !w.step() {
		return
	}
	node := hmacNode{value: v, kind: kind}
	if _, seen := w.visited[node]; seen {
		return
	}
	w.visited[node] = struct{}{}
	w.pending = append(w.pending, node)
}

func (w *hmacWalk) followAll(values []ssa.Value, kind hmacValueKind) {
	for i := 0; i < len(values) && w.steps < hmacTraceLimit; i++ {
		w.follow(values[i], kind)
	}
}

func (w *hmacWalk) visit(v ssa.Value, kind hmacValueKind) {
	switch v := v.(type) {
	case *ssa.Parameter:
		w.origin.parameters = append(w.origin.parameters, hmacParameter{parameter: v, kind: kind})
	case *ssa.Call:
		w.visitCall(v, 0, kind)
	case *ssa.Extract:
		switch tuple := v.Tuple.(type) {
		case *ssa.Call:
			w.visitCall(tuple, v.Index, kind)
		case *ssa.TypeAssert:
			if v.Index == 0 {
				w.follow(tuple.X, kind)
			}
		}
	case *ssa.Phi:
		w.followAll(v.Edges, kind)
	case *ssa.UnOp:
		// A load reads the content of the variable at its address.
		if v.Op == token.MUL {
			w.follow(v.X, kind)
		}
	case *ssa.BinOp:
		// A concatenation keeps the digest in its result. Its type is not
		// checked, because it is a type parameter in a generic function.
		if v.Op == token.ADD {
			w.follow(v.X, kind)
			w.follow(v.Y, kind)
		}
	case *ssa.Slice:
		// A slice of a string, of a slice or, through its address, of an array.
		w.follow(v.X, kind)
	case *ssa.MakeSlice:
		w.visitWrites(v, kind)
	case *ssa.Alloc:
		w.visitVariable(v, kind)
	case *ssa.FreeVar:
		// A closure reads a variable of the function that creates it.
		w.follow(w.state.binding(v), kind)
	default:
		w.follow(unchangedOperand(v), kind)
	}
}

// visitCall follows the result at index of call.
func (w *hmacWalk) visitCall(call *ssa.Call, index int, kind hmacValueKind) {
	common := call.Common()
	if common.IsInvoke() {
		// Sum appends the digest to its argument and returns the result.
		if kind == hmacDigest && common.Method.Name() == hashSumMethod {
			w.follow(common.Value, hmacHash)
		}
		return
	}
	if builtin, ok := common.Value.(*ssa.Builtin); ok {
		if kind == hmacDigest && builtin.Name() == "append" {
			w.followAll(common.Args, kind)
		}
		return
	}
	callee := common.StaticCallee()
	if callee == nil {
		return
	}
	name := functionFullName(callee)
	if name == hmacConstructor {
		w.origin.found = w.origin.found || kind == hmacHash
		return
	}
	if _, ok := hmacDigestPropagators[name]; ok {
		if kind == hmacDigest {
			w.followAll(common.Args, kind)
		}
		return
	}

	origin := w.state.resultOrigin(callee, index, kind)
	w.origin.found = w.origin.found || origin.found
	for _, p := range origin.parameters {
		switch position := slices.Index(callee.Params, p.parameter); {
		case position < 0:
			// A parameter of an enclosing function, which the callee reads
			// through a variable that it captures.
			w.follow(p.parameter, p.kind)
		case position < len(common.Args):
			// The function is entered through this call: only the arguments
			// of this call count.
			w.follow(common.Args[position], p.kind)
		}
	}
}

// visitVariable follows what is stored into the local variable at addr, by
// its own function or by a closure that captures it.
func (w *hmacWalk) visitVariable(addr ssa.Value, kind hmacValueKind) {
	refs := addr.Referrers()
	if refs == nil {
		return
	}
	for _, ref := range *refs {
		if !w.step() {
			return
		}
		switch ref := ref.(type) {
		case *ssa.Store:
			if ref.Addr == addr {
				w.follow(ref.Val, kind)
			}
		case *ssa.MakeClosure:
			// The closure assigns the variable through its own reference to it.
			closure, ok := ref.Fn.(*ssa.Function)
			if !ok {
				continue
			}
			for i, binding := range ref.Bindings {
				if binding == addr && i < len(closure.FreeVars) {
					w.visitVariable(closure.FreeVars[i], kind)
				}
			}
		case *ssa.IndexAddr:
			// An element of a local array, which is how variadic arguments
			// are passed.
			if ref.X == addr {
				w.visitVariable(ref, kind)
			}
		case *ssa.Slice:
			// A local array is filled through a slice of it.
			if ref.X == addr {
				w.visitWrites(ref, kind)
			}
		}
	}
}

// visitWrites follows the digests that are written into buffer, a slice, by
// the functions that fill their argument instead of returning a result.
func (w *hmacWalk) visitWrites(buffer ssa.Value, kind hmacValueKind) {
	refs := buffer.Referrers()
	if kind != hmacDigest || refs == nil {
		return
	}
	for _, ref := range *refs {
		if !w.step() {
			return
		}
		switch ref := ref.(type) {
		case *ssa.Slice:
			// A part of the buffer.
			if ref.X == buffer {
				w.visitWrites(ref, kind)
			}
		case *ssa.Call:
			common := ref.Common()
			args := common.Args
			if common.IsInvoke() {
				// Sum appends the digest to its argument, so Sum(x[:0])
				// writes the digest at the start of x.
				if isEmptySlice(buffer) && common.Method.Name() == hashSumMethod && len(args) == 1 && args[0] == buffer {
					w.follow(common.Value, hmacHash)
				}
				continue
			}
			if builtin, ok := common.Value.(*ssa.Builtin); ok {
				if builtin.Name() == "copy" && len(args) == 2 && args[0] == buffer {
					w.follow(args[1], kind)
				}
				continue
			}
			callee := common.StaticCallee()
			if callee == nil {
				continue
			}
			writer, ok := hmacBufferWriters[functionFullName(callee)]
			if ok && writer.source < len(args) && args[writer.buffer] == buffer {
				w.follow(args[writer.source], kind)
			}
		}
	}
}

// binding returns what the free variable of a closure is bound to by the
// instruction that creates the closure: a variable of the enclosing function,
// or a free variable of that function when it is a closure itself.
func (s *hmacComparisonState) binding(freeVar *ssa.FreeVar) ssa.Value {
	s.buildIndex()
	closure := freeVar.Parent()
	site := s.closures[closure]
	index := slices.Index(closure.FreeVars, freeVar)
	if site == nil || index < 0 || index >= len(site.Bindings) {
		return nil
	}
	return site.Bindings[index]
}

// buildIndex records, in one pass over the package, the static calls of each
// function and the instruction that creates each closure.
func (s *hmacComparisonState) buildIndex() {
	if s.callSites != nil {
		return
	}
	s.callSites = make(map[*ssa.Function][]ssa.CallInstruction)
	s.closures = make(map[*ssa.Function]*ssa.MakeClosure)
	TraverseSSA(s.funcs, func(_ *ssa.BasicBlock, instr ssa.Instruction) {
		switch instr := instr.(type) {
		case *ssa.MakeClosure:
			if closure, ok := instr.Fn.(*ssa.Function); ok {
				s.closures[closure] = instr
			}
		case ssa.CallInstruction:
			callee := instr.Common().StaticCallee()
			if callee == nil {
				return
			}
			// A call of a generic function goes through an instance of it.
			if origin := callee.Origin(); origin != nil {
				callee = origin
			}
			s.callSites[callee] = append(s.callSites[callee], instr)
		}
	})
}
