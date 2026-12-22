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
	"go/types"
	"testing"

	"golang.org/x/tools/go/ssa"
)

func TestCollectAnalyzerFunctions(t *testing.T) {
	pkg := buildTestSSA(t, `package p
		func entry() { mid() }
		func mid() { leaf() }
		func leaf() { mid() }
	`)
	got := collectAnalyzerFunctions([]*ssa.Function{pkg.Func("entry")})
	if len(got) != 3 || got[0] != pkg.Func("entry") || got[1] != pkg.Func("mid") || got[2] != pkg.Func("leaf") {
		t.Fatalf("expected entry, mid and leaf exactly once, got %v", got)
	}
}

func TestLocalRedirectSharedPhi(t *testing.T) {
	var value ssa.Value = ssa.NewConst(constant.MakeString("/tasks/"), types.Typ[types.String])
	for range 50 {
		value = &ssa.Phi{Edges: []ssa.Value{value, value}}
	}
	if !isLocalRedirect(value) {
		t.Fatal("shared safe branches should preserve the local prefix")
	}
}

func TestLocalRedirectPhiCycle(t *testing.T) {
	local := ssa.NewConst(constant.MakeString("/tasks/"), types.Typ[types.String])
	cycle := &ssa.Phi{}
	cycle.Edges = []ssa.Value{local, cycle}
	if isLocalRedirect(cycle) {
		t.Fatal("an unresolved cycle must not be classified as safe")
	}
}

func TestLocalRedirectDepthLimit(t *testing.T) {
	var value ssa.Value = ssa.NewConst(constant.MakeString("/tasks/"), types.Typ[types.String])
	for range 65 {
		value = &ssa.Phi{Edges: []ssa.Value{value}}
	}
	if isLocalRedirect(value) {
		t.Fatal("an unresolved prefix beyond the depth limit must not be classified as safe")
	}
}
