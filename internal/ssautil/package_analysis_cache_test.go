package ssautil_test

import (
	"os"
	"path/filepath"
	"sync"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	"golang.org/x/tools/go/analysis"
	"golang.org/x/tools/go/analysis/passes/buildssa"
	"golang.org/x/tools/go/analysis/passes/ctrlflow"
	"golang.org/x/tools/go/analysis/passes/inspect"
	"golang.org/x/tools/go/callgraph"
	"golang.org/x/tools/go/packages"
	"golang.org/x/tools/go/ssa"

	"github.com/securego/gosec/v2"
	"github.com/securego/gosec/v2/internal/ssautil"
)

func buildSSAFromSource(source string) *buildssa.SSA {
	GinkgoHelper()

	tempDir, err := os.MkdirTemp("", "ssautil-cache-test")
	Expect(err).NotTo(HaveOccurred())
	DeferCleanup(func() {
		_ = os.RemoveAll(tempDir)
	})

	err = os.WriteFile(filepath.Join(tempDir, "go.mod"), []byte("module testcache\n\ngo 1.25\n"), 0o600)
	Expect(err).NotTo(HaveOccurred())

	err = os.WriteFile(filepath.Join(tempDir, "main.go"), []byte(source), 0o600)
	Expect(err).NotTo(HaveOccurred())

	pkgs, err := packages.Load(&packages.Config{Mode: gosec.LoadMode, Dir: tempDir}, ".")
	Expect(err).NotTo(HaveOccurred())
	if len(pkgs) == 0 {
		Expect(pkgs).NotTo(BeEmpty(), "packages.Load returned no packages")
		return nil
	}
	Expect(pkgs[0].Errors).To(BeEmpty())

	pass := &analysis.Pass{
		Fset:       pkgs[0].Fset,
		Files:      pkgs[0].Syntax,
		Pkg:        pkgs[0].Types,
		TypesInfo:  pkgs[0].TypesInfo,
		TypesSizes: pkgs[0].TypesSizes,
		ResultOf:   make(map[*analysis.Analyzer]any),
		Report:     func(analysis.Diagnostic) {},
	}

	pass.Analyzer = inspect.Analyzer
	iRes, err := inspect.Analyzer.Run(pass)
	Expect(err).NotTo(HaveOccurred())
	pass.ResultOf[inspect.Analyzer] = iRes

	pass.Analyzer = ctrlflow.Analyzer
	cfRes, err := ctrlflow.Analyzer.Run(pass)
	Expect(err).NotTo(HaveOccurred())
	pass.ResultOf[ctrlflow.Analyzer] = cfRes

	res, err := buildssa.Analyzer.Run(pass)
	Expect(err).NotTo(HaveOccurred())

	ssaResult, ok := res.(*buildssa.SSA)
	Expect(ok).To(BeTrue())
	Expect(ssaResult).NotTo(BeNil())
	Expect(ssaResult.SrcFuncs).NotTo(BeEmpty())

	return ssaResult
}

var _ = Describe("PackageAnalysisCache", func() {
	It("matches CHA caller sites across direct and dynamic calls", func() {
		result := buildSSAFromSource(`package sample
func direct(n int) int { return n }
var fromInit = direct(1)
func caller(){ go direct(1); defer direct(2); direct(3) }
func dynamic(s string){}
func invoke(f func(string)){ f("foo") }
type T struct{}
func (T) M() { dynamic("bar") }
func closure(){ f:=func(){dynamic("baz")}; f() }
func generic[A any](x A)A{return x}
func start(){generic(1)}
type I interface{M()}
func method(i I){i.M()}
func hidden(){}
type unexported struct{}
func(unexported) call(){hidden()}
func unused(){}
`)
		cache := ssautil.NewLocalCache(result)
		sites := func(n *callgraph.Node) map[ssa.CallInstruction]int {
			m := make(map[ssa.CallInstruction]int)
			if n != nil {
				for _, edge := range n.In {
					m[edge.Site]++
				}
			}
			return m
		}
		var nodes [8]*callgraph.Node
		var wg sync.WaitGroup
		for i := range nodes {
			wg.Go(func() { nodes[i] = cache.CallerNode(result.Pkg.Func("direct")) })
		}
		wg.Wait()
		Expect(nodes[0].In).To(HaveLen(4))
		for _, n := range nodes {
			Expect(n).To(BeIdenticalTo(nodes[0]))
		}
		graph := cache.CallGraph()
		for _, fn := range result.SrcFuncs {
			Expect(sites(cache.CallerNode(fn))).To(Equal(sites(graph.Nodes[fn])), fn.String())
		}
	})

	It("returns nil callgraph for nil receiver", func() {
		var cache *ssautil.PackageAnalysisCache
		Expect(cache.CallGraph()).To(BeNil())
	})

	It("returns nil callgraph when SSA is nil", func() {
		cache := ssautil.NewPackageAnalysisCache(nil)
		Expect(cache.CallGraph()).To(BeNil())
	})

	It("returns nil callgraph when source functions are empty", func() {
		cache := ssautil.NewPackageAnalysisCache(&buildssa.SSA{})
		Expect(cache.CallGraph()).To(BeNil())
	})

	It("returns nil callgraph when first source function is nil", func() {
		cache := ssautil.NewPackageAnalysisCache(&buildssa.SSA{SrcFuncs: []*ssa.Function{nil}})
		Expect(cache.CallGraph()).To(BeNil())
	})

	It("builds and memoizes callgraph for valid SSA", func() {
		ssaResult := buildSSAFromSource(`package main

func helper() {}

func main() {
	helper()
}`)
		cache := ssautil.NewPackageAnalysisCache(ssaResult)

		first := cache.CallGraph()
		Expect(first).NotTo(BeNil())

		second := cache.CallGraph()
		Expect(second).To(BeIdenticalTo(first))
	})

	It("shares calls in instruction order and skips nil functions", func() {
		result := buildSSAFromSource(`package main
func first() {}
func second() {}
func main() { first(); second() }`)
		result.SrcFuncs = append([]*ssa.Function{nil}, result.SrcFuncs...)
		cache := ssautil.NewPackageAnalysisCache(result)
		var indexes [8][]*ssa.Call
		var wg sync.WaitGroup
		for i := range indexes {
			wg.Go(func() { indexes[i] = cache.Calls() })
		}
		wg.Wait()
		Expect(indexes[0]).To(HaveLen(2))
		Expect(indexes[0][0].Common().StaticCallee().Name()).To(Equal("first"))
		Expect(indexes[0][1].Common().StaticCallee().Name()).To(Equal("second"))
		for _, calls := range indexes[1:] {
			Expect(&calls[0]).To(BeIdenticalTo(&indexes[0][0]))
		}
		Expect(cache.CallGraph()).NotTo(BeNil())
	})

	It("is concurrency-safe and initializes once", func() {
		ssaResult := buildSSAFromSource(`package main

func helper() {}

func main() {
	helper()
}`)
		cache := ssautil.NewPackageAnalysisCache(ssaResult)

		const workers = 12
		graphs := make([]any, workers)
		var wg sync.WaitGroup

		for i := range workers {
			wg.Add(1)
			go func(idx int) {
				defer wg.Done()
				graphs[idx] = cache.CallGraph()
			}(i)
		}
		wg.Wait()

		Expect(graphs[0]).NotTo(BeNil())
		for i := 1; i < workers; i++ {
			Expect(graphs[i]).To(BeIdenticalTo(graphs[0]))
		}
	})
})
