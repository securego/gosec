package analyzers

import (
	"testing"

	"golang.org/x/tools/go/ssa"
)

func TestReachabilityMatchesGraphWalk(t *testing.T) {
	pkg := buildTestSSA(t, `package p
		func loop(n int) int {
			for n > 0 {
				if n == 3 { break }
				n--
			}
			return n
		}
		func other() {}`)
	blocks := pkg.Func("loop").Blocks
	foreign := pkg.Func("other").Blocks[0]
	ra := NewRangeAnalyzer()
	defer ra.Release()

	// Compare every start/target pair with a separate pointer-based walk.
	for _, start := range blocks {
		for _, excluded := range append([]*ssa.BasicBlock{foreign}, blocks...) {
			seen := make(map[*ssa.BasicBlock]bool)
			var walk func(*ssa.BasicBlock)
			walk = func(b *ssa.BasicBlock) {
				if seen[b] || b == excluded {
					return
				}
				seen[b] = true
				for _, next := range b.Succs {
					walk(next)
				}
			}
			walk(start)
			for _, target := range blocks {
				want := start == target || seen[target]
				if got := ra.IsReachable(start, target, excluded); got != want {
					t.Fatalf("%v -> %v excluding %v: got %t, want %t", start, target, excluded, got, want)
				}
			}
		}
	}
}

func TestReachabilitySyntheticBlocks(t *testing.T) {
	ra := NewRangeAnalyzer()
	defer ra.Release()
	a, b, c := &ssa.BasicBlock{}, &ssa.BasicBlock{}, &ssa.BasicBlock{}
	a.Succs = []*ssa.BasicBlock{b}
	b.Succs = []*ssa.BasicBlock{a, c}
	if !ra.IsReachable(a, c) || ra.IsReachable(a, c, b, c) || ra.IsReachable(c, a) {
		t.Fatal("blocks sharing an index must be tracked separately")
	}
}
