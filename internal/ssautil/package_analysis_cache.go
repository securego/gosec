package ssautil

import (
	"sync"

	"golang.org/x/tools/go/analysis/passes/buildssa"
	"golang.org/x/tools/go/callgraph"
	"golang.org/x/tools/go/callgraph/cha"
	"golang.org/x/tools/go/ssa"

	"github.com/securego/gosec/v2/issue"
)

// PackageAnalysisCache stores expensive SSA-derived artifacts that can be
// shared by multiple analyzers running on the same package.
type PackageAnalysisCache struct {
	ssa *buildssa.SSA

	Snippets  issue.SnippetCache
	callsOnce sync.Once
	calls     []*ssa.Call

	callGraphOnce sync.Once
	callGraph     *callgraph.Graph
}

// NewPackageAnalysisCache builds a cache object for a package-level SSA result.
func NewPackageAnalysisCache(ssaResult *buildssa.SSA) *PackageAnalysisCache {
	return &PackageAnalysisCache{ssa: ssaResult}
}

// CallGraph returns a lazily initialized CHA call graph for the package.
// It is safe for concurrent use by multiple analyzers.
func (c *PackageAnalysisCache) CallGraph() *callgraph.Graph {
	if c == nil {
		return nil
	}

	c.callGraphOnce.Do(func() {
		if c.ssa == nil {
			return
		}
		for _, fn := range c.ssa.SrcFuncs {
			if fn != nil {
				c.callGraph = cha.CallGraph(fn.Prog)
				break
			}
		}
	})

	return c.callGraph
}

// Calls returns a read-only index in source function, block and instruction order.
func (c *PackageAnalysisCache) Calls() []*ssa.Call {
	c.callsOnce.Do(func() {
		if c.ssa == nil {
			return
		}
		for _, fn := range c.ssa.SrcFuncs {
			if fn == nil {
				continue
			}
			for _, block := range fn.Blocks {
				for _, instr := range block.Instrs {
					if call, ok := instr.(*ssa.Call); ok {
						c.calls = append(c.calls, call)
					}
				}
			}
		}
	})
	return c.calls
}
