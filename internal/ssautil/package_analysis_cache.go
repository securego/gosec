package ssautil

import (
	"go/types"
	"sync"

	"golang.org/x/tools/go/analysis/passes/buildssa"
	"golang.org/x/tools/go/callgraph"
	"golang.org/x/tools/go/callgraph/cha"
	"golang.org/x/tools/go/ssa"
)

// PackageAnalysisCache stores expensive SSA-derived artifacts that can be
// shared by multiple analyzers running on the same package.
type PackageAnalysisCache struct {
	ssa       *buildssa.SSA
	local     bool
	indexOnce sync.Once
	incoming  map[*ssa.Function]*callgraph.Node
	dynamic   []*types.Signature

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

// NewLocalCache is only for buildssa results with a complete source function list
// and dependencies loaded from type information, not external SSA programs.
func NewLocalCache(result *buildssa.SSA) *PackageAnalysisCache {
	return &PackageAnalysisCache{ssa: result, local: true}
}

// CallerNode returns a read-only node for inspecting incoming edges only.
// A package-level non-generic function cannot be targeted by method dispatch
// or a synthetic method wrapper. Dynamic calls with an identical signature
// can still reach it under CHA, even when its address is never taken.
func (c *PackageAnalysisCache) CallerNode(fn *ssa.Function) *callgraph.Node {
	if c.local && c.ssa != nil && isPackageFunction(fn) && fn.Pkg == c.ssa.Pkg && fn.Synthetic == "" && fn.Signature != nil && fn.Signature.TypeParams() == nil {
		c.indexOnce.Do(c.indexCalls)
		if node, ok := c.directNode(fn); ok {
			return node
		}
	}
	if graph := c.CallGraph(); graph != nil {
		return graph.Nodes[fn]
	}
	return nil
}

func isPackageFunction(fn *ssa.Function) bool {
	return fn != nil && fn.Pkg != nil && fn.Pkg.Func(fn.Name()) == fn
}

func (c *PackageAnalysisCache) directNode(fn *ssa.Function) (*callgraph.Node, bool) {
	node, ok := c.incoming[fn]
	// A nil entry marks a caller whose inclusion depends on CHA reachability.
	if ok && node == nil {
		return nil, false
	}
	for _, sig := range c.dynamic {
		if types.Identical(sig, fn.Signature) {
			return nil, false
		}
	}
	return node, true
}

func (c *PackageAnalysisCache) indexCalls() {
	c.incoming = make(map[*ssa.Function]*callgraph.Node)
	c.indexFunction(c.ssa.Pkg.Func("init"))
	for _, fn := range c.ssa.SrcFuncs {
		c.indexFunction(fn)
	}
}

func (c *PackageAnalysisCache) indexFunction(fn *ssa.Function) {
	if fn == nil {
		return
	}
	for _, block := range fn.Blocks {
		for _, ins := range block.Instrs {
			site, ok := ins.(ssa.CallInstruction)
			if !ok || site.Common().IsInvoke() {
				continue
			}
			call := site.Common()
			if callee := call.StaticCallee(); callee != nil {
				if callee.Pkg == c.ssa.Pkg && isPackageFunction(callee) {
					c.addCaller(fn, site, callee)
				}
			} else if _, builtin := call.Value.(*ssa.Builtin); !builtin {
				c.dynamic = append(c.dynamic, call.Signature())
			}
		}
	}
}

func (c *PackageAnalysisCache) addCaller(fn *ssa.Function, site ssa.CallInstruction, callee *ssa.Function) {
	if !isPackageFunction(fn) {
		c.incoming[callee] = nil
		return
	}
	node, ok := c.incoming[callee]
	if !ok {
		node = &callgraph.Node{Func: callee}
		c.incoming[callee] = node
	}
	if node != nil {
		node.In = append(node.In, &callgraph.Edge{Caller: &callgraph.Node{Func: fn}, Site: site, Callee: node})
	}
}
