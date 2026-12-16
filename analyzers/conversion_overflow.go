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
	"fmt"
	"go/types"
	"math"
	"strings"

	"golang.org/x/tools/go/analysis"
	"golang.org/x/tools/go/analysis/passes/buildssa"
	"golang.org/x/tools/go/ssa"

	"github.com/securego/gosec/v2/internal/ssautil"
	"github.com/securego/gosec/v2/issue"
)

// newConversionOverflowAnalyzer creates a new analysis.Analyzer for detecting integer overflows in conversions.
func newConversionOverflowAnalyzer(id string, description string) *analysis.Analyzer {
	return &analysis.Analyzer{
		Name:     id,
		Doc:      description,
		Run:      runConversionOverflow,
		Requires: []*analysis.Analyzer{buildssa.Analyzer},
	}
}

type conversionPair struct {
	src types.BasicKind
	dst types.BasicKind
}

type overflowState struct {
	*BaseAnalyzerState
	msgCache map[conversionPair]string
}

func newOverflowState(pass *analysis.Pass) *overflowState {
	return &overflowState{
		BaseAnalyzerState: NewBaseState(pass),
		msgCache:          make(map[conversionPair]string),
	}
}

// runConversionOverflow analyzes the SSA representation of the code to find potential integer overflows in type conversions.
func runConversionOverflow(pass *analysis.Pass) (any, error) {
	ssaResult, err := ssautil.GetSSAResult(pass)
	if err != nil {
		return nil, fmt.Errorf("building ssa representation: %w", err)
	}

	state := newOverflowState(pass)
	defer state.Release()
	issues := []*issue.Issue{}
	for _, mcall := range ssaResult.SSA.SrcFuncs {
		state.Reset()
		for _, block := range mcall.DomPreorder() {
			for _, instr := range block.Instrs {
				switch instr := instr.(type) {
				case *ssa.Convert:
					srcInfo, err := GetIntTypeInfo(instr.X.Type())
					if err != nil {
						continue
					}
					dstInfo, err := GetIntTypeInfo(instr.Type())
					if err != nil {
						continue
					}

					// Skip conversions between platform-word-sized
					// types (e.g. uintptr -> int) since they never
					// truncate bits.
					if isSameWidthPlatformConversion(instr.X.Type(), instr.Type()) {
						continue
					}

					if hasOverflow(srcInfo, dstInfo) {
						if state.isSafeConversion(instr, dstInfo) {
							continue
						}

						srcBasic, _ := instr.X.Type().Underlying().(*types.Basic)
						dstBasic, _ := instr.Type().Underlying().(*types.Basic)

						if srcBasic == nil || dstBasic == nil {
							continue
						}

						pair := conversionPair{
							src: srcBasic.Kind(),
							dst: dstBasic.Kind(),
						}
						msg, ok := state.msgCache[pair]
						if !ok {
							msg = fmt.Sprintf("integer overflow conversion %s -> %s", srcBasic.Name(), dstBasic.Name())
							state.msgCache[pair] = msg
						}

						issues = append(issues, newIssue(pass.Analyzer.Name,
							msg,
							pass.Fset,
							instr.Pos(),
							issue.High,
							issue.Medium,
						))
					}
				}
			}
		}
	}

	if len(issues) > 0 {
		return issues, nil
	}
	return nil, nil
}

// isSafeConversion checks if a specific conversion instruction is safe from overflow, considering logic and constraints.
func (s *overflowState) isSafeConversion(instr *ssa.Convert, dstInt IntTypeInfo) bool {
	// Check for constant conversions.
	if constVal, ok := instr.X.(*ssa.Const); ok {
		if IsConstantInTypeRange(constVal, dstInt) {
			return true
		}
	}

	// Check for explicit range checks.
	if s.hasRangeCheck(instr.X, dstInt, instr.Block()) {
		return true
	}

	// Same-width signed/unsigned conversions that only reinterpret the
	// bit pattern for encoding/binary are lossless by construction: the
	// package offers no signed variants, so e.g. uint32(i) passed to
	// binary.BigEndian.AppendUint32 and int32(binary.BigEndian.Uint32(b))
	// are the intended way to encode and decode signed values.
	if isBinaryEndianReinterpretation(instr) {
		return true
	}
	return false
}

// binaryEndianWidths maps the encoding/binary ByteOrder and
// AppendByteOrder integer methods to the width of the value they encode
// or decode.
var binaryEndianWidths = map[string]int{
	"Uint16":       16,
	"Uint32":       32,
	"Uint64":       64,
	"PutUint16":    16,
	"PutUint32":    32,
	"PutUint64":    64,
	"AppendUint16": 16,
	"AppendUint32": 32,
	"AppendUint64": 64,
}

// isBinaryEndianReinterpretation reports whether instr is a same-width
// signed/unsigned conversion whose only purpose is to reinterpret the
// bit pattern for an encoding/binary endian method: either a signed
// value converted to the unsigned type of the same width and passed
// directly as the value argument of a matching PutUint*/AppendUint*
// call, or the result of a Uint* call converted to the signed type of
// the same width. Any other use of the converted value keeps the
// conversion subject to the overflow check.
func isBinaryEndianReinterpretation(instr *ssa.Convert) bool {
	srcBasic, _ := instr.X.Type().Underlying().(*types.Basic)
	dstBasic, _ := instr.Type().Underlying().(*types.Basic)
	if srcBasic == nil || dstBasic == nil {
		return false
	}

	width, signedToUnsigned, ok := sameWidthSignedUnsigned(srcBasic.Kind(), dstBasic.Kind())
	if !ok {
		return false
	}

	if !signedToUnsigned {
		// Decoding: int32(binary.BigEndian.Uint32(b)).
		call, ok := instr.X.(*ssa.Call)
		if !ok {
			return false
		}
		name, _, ok := binaryEndianMethod(call)
		return ok && binaryEndianWidths[name] == width && strings.HasPrefix(name, "Uint")
	}

	// Encoding: binary.BigEndian.AppendUint32(buf, uint32(i)). Every use
	// of the converted value must be the value argument of a matching
	// PutUint*/AppendUint* call.
	refs := instr.Referrers()
	if refs == nil || len(*refs) == 0 {
		return false
	}
	for _, ref := range *refs {
		call, ok := ref.(*ssa.Call)
		if !ok {
			return false
		}
		name, valueArg, ok := binaryEndianMethod(call)
		if !ok || binaryEndianWidths[name] != width || valueArg < 0 ||
			valueArg >= len(call.Call.Args) || call.Call.Args[valueArg] != instr {
			return false
		}
	}
	return true
}

// sameWidthSignedUnsigned reports the width when src and dst are the
// signed and unsigned integer types of the same width (16, 32, or 64
// bits), and whether the conversion goes from signed to unsigned.
func sameWidthSignedUnsigned(src, dst types.BasicKind) (width int, signedToUnsigned bool, ok bool) {
	switch {
	case src == types.Int16 && dst == types.Uint16:
		return 16, true, true
	case src == types.Uint16 && dst == types.Int16:
		return 16, false, true
	case src == types.Int32 && dst == types.Uint32:
		return 32, true, true
	case src == types.Uint32 && dst == types.Int32:
		return 32, false, true
	case src == types.Int64 && dst == types.Uint64:
		return 64, true, true
	case src == types.Uint64 && dst == types.Int64:
		return 64, false, true
	}
	return 0, false, false
}

// binaryEndianMethod identifies a call to an encoding/binary ByteOrder
// or AppendByteOrder integer method, whether made on a concrete endian
// value (binary.BigEndian, binary.LittleEndian, binary.NativeEndian)
// or through the binary.ByteOrder / binary.AppendByteOrder interfaces.
// It returns the method name and, for PutUint*/AppendUint* methods, the
// index of the value argument in call.Call.Args (-1 for Uint* methods).
func binaryEndianMethod(call *ssa.Call) (name string, valueArg int, ok bool) {
	receiverArg := 0
	if call.Call.IsInvoke() {
		method := call.Call.Method
		if method == nil || method.Pkg() == nil || method.Pkg().Path() != "encoding/binary" {
			return "", -1, false
		}
		name = method.Name()
	} else {
		fn := call.Call.StaticCallee()
		if fn == nil || fn.Pkg == nil || fn.Pkg.Pkg.Path() != "encoding/binary" ||
			fn.Signature == nil || fn.Signature.Recv() == nil {
			return "", -1, false
		}
		name = fn.Name()
		// Static method calls pass the receiver as the first argument.
		receiverArg = 1
	}

	if _, ok := binaryEndianWidths[name]; !ok {
		return "", -1, false
	}
	if strings.HasPrefix(name, "Uint") {
		// Uint*(buf): no value argument.
		if len(call.Call.Args) != receiverArg+1 {
			return "", -1, false
		}
		return name, -1, true
	}
	// PutUint*(buf, value) and AppendUint*(buf, value).
	if len(call.Call.Args) != receiverArg+2 {
		return "", -1, false
	}
	return name, receiverArg + 1, true
}

func hasOverflow(srcInfo, dstInfo IntTypeInfo) bool {
	return srcInfo.Min < dstInfo.Min || srcInfo.Max > dstInfo.Max
}

// isSameWidthPlatformConversion returns true when both the source
// and destination are platform-word-sized integer types (e.g.
// uintptr -> int). These conversions never truncate bits because
// Go guarantees both types have the same width on every platform.
func isSameWidthPlatformConversion(src, dst types.Type) bool {
	srcBasic, _ := src.Underlying().(*types.Basic)
	dstBasic, _ := dst.Underlying().(*types.Basic)
	if srcBasic == nil || dstBasic == nil {
		return false
	}
	return isPlatformWordType(srcBasic.Kind()) &&
		isPlatformWordType(dstBasic.Kind())
}

func isPlatformWordType(k types.BasicKind) bool {
	switch k {
	case types.Int, types.Uint, types.Uintptr:
		return true
	}
	return false
}

// hasRangeCheck determines if there is a valid range check for the given value that ensures safety.
func (s *overflowState) hasRangeCheck(v ssa.Value, dstInt IntTypeInfo, block *ssa.BasicBlock) bool {
	// Clear visited map for new resolution
	clear(s.Visited)

	res := s.Analyzer.ResolveRange(v, block)
	defer s.Analyzer.releaseResult(res)

	// Check for explicit values
	if ExplicitValsInRange(res.explicitPositiveVals, res.explicitNegativeVals, dstInt) {
		return true
	}

	// Check all predecessors for OR support.
	if len(block.Preds) > 1 {
		allPredsSafe := true
		for _, pred := range block.Preds {
			if !s.isSafeFromPredecessor(v, dstInt, pred, block) {
				allPredsSafe = false
				break
			}
		}
		if allPredsSafe {
			return true
		}
	}

	// Relax requirement: If we have a definitive range (both set) and it's safe,
	// we allow it even if not explicitly "checked" by an IF,
	// because definition-based ranges (like constants or arithmetic on constants) are certain.
	isDefinitiveSafe := res.minValueSet && res.maxValueSet

	if !res.isRangeCheck && !isDefinitiveSafe {
		return false
	}

	return s.validateRangeLimits(v, res, dstInt)
}

func (s *overflowState) validateRangeLimits(v ssa.Value, res *rangeResult, dstInt IntTypeInfo) bool {
	minValue, minValueSet, maxValue, maxValueSet := res.minValue, res.minValueSet, res.maxValue, res.maxValueSet
	isSrcUnsigned := isUint(v)

	// Check for impossible ranges (disjoint)
	if !isSrcUnsigned {
		if minValueSet && maxValueSet && toInt64(minValue) > toInt64(maxValue) {
			return true
		}
	}
	if isSrcUnsigned && minValueSet && maxValueSet && minValue > maxValue {
		return true
	}

	srcInt, err := GetIntTypeInfo(v.Type())
	if err != nil {
		return false
	}

	if dstInt.Signed {
		if isSrcUnsigned {
			return maxValueSet && maxValue <= dstInt.Max
		}
		minSafe := true
		if srcInt.Min < dstInt.Min {
			minSafe = minValueSet && toInt64(minValue) >= dstInt.Min
		}
		maxSafe := true
		if srcInt.Max > dstInt.Max {
			maxSafe = maxValueSet && toInt64(maxValue) <= toInt64(dstInt.Max)
		}
		return minSafe && maxSafe
	}
	if isSrcUnsigned {
		return maxValueSet && maxValue <= dstInt.Max
	}
	minSafe := true
	if srcInt.Min < 0 {
		minBound := int64(0)
		if res.isRangeCheck && maxValueSet && toInt64(maxValue) > signedMaxForUnsignedSize(dstInt.Size) {
			minBound = signedMinForUnsignedSize(dstInt.Size)
		}
		minSafe = minValueSet && toInt64(minValue) >= minBound
	}
	maxSafe := true
	if srcInt.Max > dstInt.Max {
		maxSafe = maxValueSet && maxValue <= dstInt.Max
	}
	return minSafe && maxSafe
}

func signedMinForUnsignedSize(size int) int64 {
	if size >= 64 {
		return math.MinInt64
	}
	return -(int64(1) << (size - 1))
}

func signedMaxForUnsignedSize(size int) int64 {
	if size >= 64 {
		return math.MaxInt64
	}
	return (int64(1) << (size - 1)) - 1
}

func (s *overflowState) isSafeFromPredecessor(v ssa.Value, dstInt IntTypeInfo, pred *ssa.BasicBlock, targetBlock *ssa.BasicBlock) bool {
	edgeValue := v
	if phi, ok := v.(*ssa.Phi); ok && phi.Block() == targetBlock {
		for i, p := range targetBlock.Preds {
			if p == pred && i < len(phi.Edges) {
				edgeValue = phi.Edges[i]
				break
			}
		}
	}

	if len(pred.Instrs) > 0 {
		if vIf, ok := pred.Instrs[len(pred.Instrs)-1].(*ssa.If); ok {
			for i, succ := range pred.Succs {
				if succ == targetBlock {
					result := s.Analyzer.getResultRangeForIfEdge(vIf, i == 0, edgeValue)
					defer s.Analyzer.releaseResult(result)
					if s.isSafeIfEdgeResult(edgeValue, dstInt, result) {
						return true
					}
				}
			}
		}
	}

	if len(pred.Preds) == 1 {
		parent := pred.Preds[0]
		if len(parent.Instrs) > 0 {
			if vIf, ok := parent.Instrs[len(parent.Instrs)-1].(*ssa.If); ok {
				for i, succ := range parent.Succs {
					if succ == pred {
						result := s.Analyzer.getResultRangeForIfEdge(vIf, i == 0, edgeValue)
						defer s.Analyzer.releaseResult(result)
						if s.isSafeIfEdgeResult(edgeValue, dstInt, result) {
							return true
						}
					}
				}
			}
		}
	}

	return false
}

func (s *overflowState) isSafeIfEdgeResult(v ssa.Value, dstInt IntTypeInfo, result *rangeResult) bool {
	if !result.isRangeCheck {
		return false
	}

	isSrcUnsigned := isUint(v)
	if dstInt.Signed {
		if isSrcUnsigned {
			return result.maxValueSet && result.maxValue <= dstInt.Max
		}
		return (result.minValueSet && toInt64(result.minValue) >= dstInt.Min) && (result.maxValueSet && toInt64(result.maxValue) <= toInt64(dstInt.Max))
	}

	if isSrcUnsigned {
		return result.maxValueSet && result.maxValue <= dstInt.Max
	}

	return (result.minValueSet && toInt64(result.minValue) >= 0) && (result.maxValueSet && result.maxValue <= dstInt.Max)
}
