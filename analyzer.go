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

// Package gosec holds the central scanning logic used by gosec security scanner
package gosec

import (
	"cmp"
	"errors"
	"fmt"
	"go/ast"
	"go/build"
	"go/token"
	"go/types"
	"log"
	"maps"
	"os"
	"path"
	"path/filepath"
	"reflect"
	"regexp"
	"runtime/debug"
	"slices"
	"strconv"
	"strings"

	"golang.org/x/sync/errgroup"
	"golang.org/x/tools/go/analysis"
	"golang.org/x/tools/go/analysis/passes/buildssa"
	"golang.org/x/tools/go/analysis/passes/ctrlflow"
	"golang.org/x/tools/go/analysis/passes/inspect"
	"golang.org/x/tools/go/packages"

	"github.com/securego/gosec/v2/analyzers"
	"github.com/securego/gosec/v2/internal/ssautil"
	"github.com/securego/gosec/v2/issue"
)

var (
	ErrNoPackageTypeInfo = errors.New("package has no type information")
	ErrNilPackage        = errors.New("nil package provided")
)

// LoadMode controls the amount of details to return when loading the packages
const LoadMode = packages.NeedName |
	packages.NeedFiles |
	packages.NeedCompiledGoFiles |
	packages.NeedImports |
	packages.NeedTypes |
	packages.NeedTypesSizes |
	packages.NeedTypesInfo |
	packages.NeedSyntax |
	packages.NeedModule |
	packages.NeedEmbedFiles |
	packages.NeedEmbedPatterns

const (
	externalSuppressionJustification = "Globally suppressed."
	aliasOfAllRules                  = "*"
	directivePrefix                  = "//gosec:disable"
)

type ignore struct {
	start        int
	end          int
	suppressions map[string][]issue.SuppressionInfo
}

type ignores map[string][]ignore

func newIgnores() ignores {
	return make(map[string][]ignore)
}

func (i ignores) parseLine(line string) (int, int) {
	parts := strings.Split(line, "-")
	start, err := strconv.Atoi(parts[0])
	if err != nil {
		start = 0
	}
	end := start
	if len(parts) > 1 {
		if e, err := strconv.Atoi(parts[1]); err == nil {
			end = e
		}
	}
	return start, end
}

func (i ignores) add(file string, line string, suppressions map[string]issue.SuppressionInfo) {
	start, end := i.parseLine(line)
	ig := ignore{
		start:        start,
		end:          end,
		suppressions: make(map[string][]issue.SuppressionInfo, len(suppressions)),
	}
	for r, s := range suppressions {
		ig.suppressions[r] = []issue.SuppressionInfo{s}
	}
	// Keep each directive's range intact, even when it is nested in another.
	i[file] = append(i[file], ig)
}

func (i ignores) get(file string, line string) map[string][]issue.SuppressionInfo {
	start, end := i.parseLine(line)
	suppressions := make(map[string][]issue.SuppressionInfo)
	for _, ig := range i[file] {
		if ig.start <= start && ig.end >= end || start <= ig.start && end >= ig.end {
			for r, ss := range ig.suppressions {
				suppressions[r] = append(suppressions[r], ss...)
			}
		}
	}
	return suppressions
}

func (i ignores) merge(other ignores) {
	for file, entries := range other {
		i[file] = append(i[file], entries...)
	}
}

// The Context is populated with data parsed from the source code as it is scanned.
// It is passed through to all rule functions as they are called. Rules may use
// this data in conjunction with the encountered AST node.
type Context struct {
	FileSet      *token.FileSet
	Comments     ast.CommentMap
	Info         *types.Info
	Pkg          *types.Package
	PkgFiles     []*ast.File
	Root         *ast.File
	Imports      *ImportTracker
	Config       Config
	Ignores      ignores
	PassedValues map[string]any
	callCache    map[ast.Node]callInfo
	snippets     *issue.SnippetCache
}

// GetFileAtNodePos returns the file at the node position in the file set available in the context.
func (ctx *Context) GetFileAtNodePos(node ast.Node) *token.File {
	return ctx.FileSet.File(node.Pos())
}

// NewIssue creates a new issue
func (ctx *Context) NewIssue(node ast.Node, ruleID, desc string,
	severity, confidence issue.Score,
) *issue.Issue {
	return ctx.snippets.New(ctx.GetFileAtNodePos(node), node, ruleID, desc, severity, confidence)
}

// Metrics used when reporting information about a scanning run.
type Metrics struct {
	NumFiles int `json:"files"`
	NumLines int `json:"lines"`
	NumNosec int `json:"nosec"`
	NumFound int `json:"found"`
}

// Merge merges the metrics from another Metrics object into this one.
func (m *Metrics) Merge(other *Metrics) {
	if other == nil {
		return
	}
	m.NumFiles += other.NumFiles
	m.NumLines += other.NumLines
	m.NumNosec += other.NumNosec
	m.NumFound += other.NumFound
}

// Analyzer object is the main object of gosec. It has methods to load and analyze
// packages, traverse ASTs, and invoke the correct checking rules on each node as required.
type Analyzer struct {
	ignoreNosec bool
	ruleset     RuleSet
	// ruleBuilders and ruleSuppressed store the original arguments passed to
	// LoadRules so that checkRules can call buildPackageRuleset to produce a
	// goroutine-local RuleSet for every concurrent package walk. Each walk
	// therefore owns its own freshly allocated rule instances, which means
	// rules are free to keep per-package mutable state (e.g. maps tracking
	// cleaned or joined variables) without any synchronisation. The shared
	// gosec.ruleset is kept for callers that use the public CheckRules API
	// directly (backward-compatible path).
	ruleBuilders      map[string]RuleBuilder
	ruleSuppressed    map[string]bool
	context           *Context
	config            Config
	logger            *log.Logger
	issues            []*issue.Issue
	stats             *Metrics
	errors            map[string][]Error // keys are file paths; values are the golang errors in those files
	tests             bool
	excludeGenerated  bool
	showIgnored       bool
	trackSuppressions bool
	concurrency       int
	analyzerSet       *analyzers.AnalyzerSet
}

// NewAnalyzer builds a new analyzer.
func NewAnalyzer(conf Config, tests bool, excludeGenerated bool, trackSuppressions bool, concurrency int, logger *log.Logger) *Analyzer {
	ignoreNoSec := false
	if enabled, err := conf.IsGlobalEnabled(Nosec); err == nil {
		ignoreNoSec = enabled
	}
	showIgnored := false
	if enabled, err := conf.IsGlobalEnabled(ShowIgnored); err == nil {
		showIgnored = enabled
	}
	if logger == nil {
		logger = log.New(os.Stderr, "[gosec]", log.LstdFlags)
	}
	return &Analyzer{
		ignoreNosec:       ignoreNoSec,
		showIgnored:       showIgnored,
		ruleset:           NewRuleSet(),
		context:           &Context{},
		config:            conf,
		logger:            logger,
		issues:            make([]*issue.Issue, 0, 16),
		stats:             &Metrics{},
		errors:            make(map[string][]Error),
		tests:             tests,
		concurrency:       concurrency,
		excludeGenerated:  excludeGenerated,
		trackSuppressions: trackSuppressions,
		analyzerSet:       analyzers.NewAnalyzerSet(),
	}
}

// SetConfig updates the analyzer configuration
func (gosec *Analyzer) SetConfig(conf Config) {
	gosec.config = conf
}

// Config returns the current configuration
func (gosec *Analyzer) Config() Config {
	return gosec.config
}

// LoadRules instantiates all the rules to be used when analyzing source
// packages
func (gosec *Analyzer) LoadRules(ruleDefinitions map[string]RuleBuilder, ruleSuppressed map[string]bool) {
	// Persist the builders so checkRules can produce per-package rule
	// instances via buildPackageRuleset, eliminating shared mutable state
	// across concurrent goroutines without requiring locks inside rules.
	gosec.ruleBuilders = ruleDefinitions
	gosec.ruleSuppressed = ruleSuppressed

	for id, def := range ruleDefinitions {
		r, nodes := def(id, gosec.config)
		gosec.ruleset.Register(r, ruleSuppressed[id], nodes...)
	}
}

// buildPackageRuleset constructs a brand-new RuleSet by re-invoking every
// stored RuleBuilder. The returned ruleset is intended to be used for a single
// package walk: because each concurrent worker calls buildPackageRuleset
// independently, every goroutine gets its own rule instances with their own
// internal state (maps, caches, etc.), so rules require no synchronisation.
func (gosec *Analyzer) buildPackageRuleset() RuleSet {
	rs := NewRuleSet()
	for id, def := range gosec.ruleBuilders {
		r, nodes := def(id, gosec.config)
		rs.Register(r, gosec.ruleSuppressed[id], nodes...)
	}
	return rs
}

// LoadAnalyzers instantiates all the analyzers to be used when analyzing source
// packages
func (gosec *Analyzer) LoadAnalyzers(analyzerDefinitions map[string]analyzers.AnalyzerDefinition, analyzerSuppressed map[string]bool) {
	for id, def := range analyzerDefinitions {
		r := def.Create(def.ID, def.Description)
		gosec.analyzerSet.Register(r, analyzerSuppressed[id])
	}
}

// Process kicks off the analysis process for a given package
func (gosec *Analyzer) Process(buildTags []string, packagePaths ...string) error {
	// Bound the lifetime of shared syntax and type information on large scans.
	const batchSize = 32
	for paths := range slices.Chunk(packagePaths, batchSize) {
		if err := gosec.processBatch(buildTags, paths); err != nil {
			return err
		}
	}
	sortErrors(gosec.errors)
	return nil
}

func (gosec *Analyzer) processBatch(buildTags, paths []string) error {
	loaded := gosec.loadBatch(paths, buildTags)
	type result struct {
		issues []*issue.Issue
		stats  Metrics
		errors map[string][]Error
		err    error
	}
	results := make([]result, len(paths))
	var workers errgroup.Group
	workers.SetLimit(max(1, gosec.concurrency))
	for i, path := range paths {
		workers.Go(func() error {
			r := &results[i]
			pkgs := loaded[path]
			if pkgs == nil {
				pkgs, r.err = gosec.load(path, buildTags)
				if r.err != nil {
					return nil
				}
			}
			for _, pkg := range pkgs {
				if pkg.Name == "" {
					continue
				}
				errs, err := ParseErrors(pkg)
				if err != nil {
					r.err = fmt.Errorf("parsing errors in pkg %q: %w", pkg.Name, err)
					return nil
				}
				if len(errs) > 0 && r.errors == nil {
					r.errors = make(map[string][]Error, len(errs))
				}
				for file, matches := range errs {
					r.errors[file] = append(r.errors[file], matches...)
				}
				issues, stats, ignores := gosec.checkRules(pkg)
				r.issues = append(r.issues, issues...)
				r.stats.Merge(stats)
				ssaIssues, ssaStats := gosec.checkAnalyzers(pkg, ignores)
				r.issues = append(r.issues, ssaIssues...)
				r.stats.Merge(ssaStats)
			}
			return nil
		})
	}
	if err := workers.Wait(); err != nil {
		return err
	}
	for i, r := range results {
		if r.err != nil {
			gosec.AppendError(paths[i], r.err)
		}
		gosec.issues = append(gosec.issues, r.issues...)
		gosec.stats.Merge(&r.stats)
		for file, matches := range r.errors {
			gosec.errors[file] = append(gosec.errors[file], matches...)
		}
	}
	return nil
}

// loadBatch shares go list and dependencies within each module. Unmatched
// paths retain load's per-directory error handling.
func (gosec *Analyzer) loadBatch(paths, buildTags []string) map[string][]*packages.Package {
	if gosec.tests || len(paths) < 2 {
		return nil
	}
	buildCtx := build.Default
	buildCtx.BuildTags = buildTags
	modules := make(map[string][]string)
	requested := make(map[string]string, len(paths))
	for _, path := range paths {
		dir, err := GetPkgAbsPath(path)
		if err != nil {
			continue
		}
		module := FindModuleRoot(dir)
		if module == "" {
			continue
		}
		if _, duplicate := requested[dir]; duplicate {
			return nil
		}
		if _, err := buildCtx.ImportDir(path, build.ImportComment); err != nil {
			continue
		}
		modules[module] = append(modules[module], dir)
		requested[dir] = path
	}
	var loads errgroup.Group
	loads.SetLimit(max(1, gosec.concurrency))
	groups := make([]map[string][]*packages.Package, len(modules))
	n := 0
	for root, dirs := range modules {
		if len(dirs) < 2 {
			continue
		}
		if len(modules) == 1 {
			return gosec.loadModule(root, dirs, buildTags, requested)
		}
		group := &groups[n]
		n++
		loads.Go(func() error {
			*group = gosec.loadModule(root, dirs, buildTags, requested)
			return nil
		})
	}
	_ = loads.Wait()
	var loaded map[string][]*packages.Package
	for _, group := range groups[:n] {
		if loaded == nil {
			loaded = group
		} else {
			maps.Copy(loaded, group)
		}
	}
	return loaded
}

func (gosec *Analyzer) loadModule(root string, dirs, buildTags []string, requested map[string]string) map[string][]*packages.Package {
	conf := &packages.Config{
		Dir:        root,
		Mode:       LoadMode | packages.NeedForTest,
		BuildFlags: CLIBuildTags(buildTags),
	}
	pkgs, err := packages.Load(conf, dirs...)
	if err != nil {
		return nil
	}
	loaded := make(map[string][]*packages.Package, len(pkgs))
	for _, pkg := range pkgs {
		if len(pkg.GoFiles) == 0 || pkg.IllTyped || len(pkg.Errors) > 0 {
			continue
		}
		dir := filepath.Dir(pkg.GoFiles[0])
		path, ok := requested[dir]
		if !ok || loaded[path] != nil {
			return nil
		}
		gosec.logger.Println("Import directory:", dir)
		loaded[path] = []*packages.Package{pkg}
	}
	return loaded
}

func (gosec *Analyzer) load(pkgPath string, buildTags []string) ([]*packages.Package, error) {
	abspath, err := GetPkgAbsPath(pkgPath)
	if err != nil {
		gosec.logger.Printf("Skipping: %s. Path doesn't exist.", abspath)
		return []*packages.Package{}, nil
	}

	gosec.logger.Println("Import directory:", abspath)

	// step 1/2: build context requires the array of build tags.
	buildD := build.Default
	buildD.BuildTags = buildTags
	basePackage, err := buildD.ImportDir(pkgPath, build.ImportComment)
	if err != nil {
		return []*packages.Package{}, fmt.Errorf("importing dir %q: %w", pkgPath, err)
	}

	// step 2/2: pass in cli encoded build flags to build correctly,
	// and set Dir to the module root of the package being loaded.
	conf := &packages.Config{
		Mode:       LoadMode,
		BuildFlags: CLIBuildTags(buildTags),
		Tests:      gosec.tests,
	}
	var patterns []string
	if modRoot := FindModuleRoot(abspath); modRoot != "" {
		conf.Dir = modRoot
		// Load module packages as a unit. go/packages chunks long filename
		// lists into incomplete packages, losing cross-file type information.
		// Keep the ad-hoc file route for sources outside a module.
		patterns = []string{abspath}
		conf.Mode |= packages.NeedForTest
	} else {
		groups := [][]string{basePackage.GoFiles, basePackage.CgoFiles}
		if gosec.tests {
			groups = append(groups, basePackage.TestGoFiles, basePackage.XTestGoFiles)
		}
		count := 0
		for _, files := range groups {
			count += len(files)
		}
		patterns = make([]string, 0, count)
		for _, files := range groups {
			for _, filename := range files {
				patterns = append(patterns, filepath.Join(abspath, filename))
			}
		}
	}
	pkgs, err := packages.Load(conf, patterns...)
	if err != nil {
		return []*packages.Package{}, fmt.Errorf("loading files from package %q: %w", pkgPath, err)
	}
	return gosec.selectTestVariants(pkgs), nil
}

// selectTestVariants avoids scanning a production package twice when its
// test-augmented variant is present. External tests remain distinct packages.
// Keep any errored base so Process can report every loader error.
func (gosec *Analyzer) selectTestVariants(pkgs []*packages.Package) []*packages.Package {
	if !gosec.tests {
		return pkgs
	}
	augmented := make(map[string]struct{})
	for _, pkg := range pkgs {
		if pkg.ForTest != "" && pkg.PkgPath == pkg.ForTest {
			augmented[pkg.PkgPath] = struct{}{}
		}
	}
	selected := make([]*packages.Package, 0, len(pkgs))
	for _, pkg := range pkgs {
		if pkg.ForTest == "" && len(pkg.Errors) == 0 && !pkg.IllTyped {
			if _, duplicated := augmented[pkg.PkgPath]; duplicated {
				continue
			}
		}
		selected = append(selected, pkg)
	}
	return selected
}

// CheckRules runs analysis on the given package.
func (gosec *Analyzer) CheckRules(pkg *packages.Package) {
	issues, stats, ignores := gosec.checkRules(pkg)
	gosec.issues = append(gosec.issues, issues...)
	gosec.stats.Merge(stats)
	if gosec.context.Ignores == nil {
		gosec.context.Ignores = newIgnores()
	}
	gosec.context.Ignores.merge(ignores)
}

// checkRules runs analysis on the given package (Stateless API).
func (gosec *Analyzer) checkRules(pkg *packages.Package) ([]*issue.Issue, *Metrics, ignores) {
	gosec.logger.Println("Checking package:", pkg.Name)
	stats := &Metrics{}
	allIgnores := newIgnores()

	callCache := callCachePool.Get().(map[ast.Node]callInfo)
	defer func() {
		clear(callCache)
		callCachePool.Put(callCache)
	}()

	// Build a goroutine-local RuleSet so this package walk owns its own fresh
	// rule instances. Rules with internal maps (e.g. readfile.cleanedVar,
	// joinedVar) are therefore safe to use without any synchronisation: each
	// concurrent worker has completely independent rule objects. Falls back to
	// the shared ruleset when builders are unavailable (direct CheckRules path).
	var pkgRuleset *RuleSet
	if len(gosec.ruleBuilders) > 0 {
		rs := gosec.buildPackageRuleset()
		pkgRuleset = &rs
	}

	snippets := new(issue.SnippetCache)
	visitor := &astVisitor{
		gosec:             gosec,
		ruleset:           pkgRuleset,
		issues:            make([]*issue.Issue, 0, 16),
		stats:             stats,
		ignoreNosec:       gosec.ignoreNosec,
		showIgnored:       gosec.showIgnored,
		trackSuppressions: gosec.trackSuppressions,
	}

	for _, file := range pkg.Syntax {
		fp := pkg.Fset.File(file.Pos())
		if fp == nil {
			// skip files which cannot be located
			continue
		}
		checkedFile := fp.Name()
		// Skip non-Go files from AST rule analysis (e.g. a cgo file is expanded in 3 different
		// files stored in the cache). Still collect nosec directives from them so SSA analyzers
		// honor suppressions mapped via //line directives.
		isGoFile := filepath.Ext(checkedFile) == ".go"
		if !isGoFile && len(file.Comments) == 0 {
			continue
		}
		if isGoFile && gosec.excludeGenerated && ast.IsGenerated(file) {
			gosec.logger.Println("Ignoring generated file:", checkedFile)
			continue
		}

		if isGoFile {
			gosec.logger.Println("Checking file:", checkedFile)
		}
		ctx := &Context{
			FileSet:      pkg.Fset,
			Config:       gosec.config,
			Comments:     ast.NewCommentMap(pkg.Fset, file, file.Comments),
			Root:         file,
			Info:         pkg.TypesInfo,
			Pkg:          pkg.Types,
			PkgFiles:     pkg.Syntax,
			Imports:      NewImportTracker(),
			PassedValues: make(map[string]any),
			callCache:    callCache,
			snippets:     snippets,
		}

		visitor.context = ctx
		visitor.updateIgnores()
		if isGoFile {
			if len(visitor.activeRuleset().Rules) > 0 {
				ast.Walk(visitor, file)
			}
			stats.NumFiles++
			stats.NumLines += pkg.Fset.File(file.Pos()).LineCount()
		}

		// Collect ignores
		if ctx.Ignores != nil {
			allIgnores.merge(ctx.Ignores)
		}
	}

	return visitor.issues, stats, allIgnores
}

// CheckAnalyzers runs analyzers on a given package.
func (gosec *Analyzer) CheckAnalyzers(pkg *packages.Package) {
	// Rely on gosec.context.Ignores being populated by CheckRules
	issues, stats := gosec.checkAnalyzers(pkg, gosec.context.Ignores)
	gosec.issues = append(gosec.issues, issues...)
	gosec.stats.Merge(stats)
}

// checkAnalyzers runs analyzers on a given package (Stateless API).
func (gosec *Analyzer) checkAnalyzers(pkg *packages.Package, allIgnores ignores) ([]*issue.Issue, *Metrics) {
	// significant performance improvement if no analyzers are loaded
	if len(gosec.analyzerSet.Analyzers) == 0 {
		return nil, &Metrics{}
	}

	if pkg == nil {
		gosec.logger.Print(ErrNilPackage)
		return nil, &Metrics{}
	}

	ssaResult, err := gosec.buildSSA(pkg)
	if err != nil || ssaResult == nil {
		errMessage := "Error building the SSA representation of the package " + pkg.Name + ": "
		if err != nil {
			errMessage += err.Error()
		}
		if ssaResult == nil {
			if err != nil {
				errMessage += ", "
			}
			errMessage += "no ssa result"
		}
		gosec.logger.Print(errMessage)
		return nil, &Metrics{}
	}
	return gosec.runWithCache(pkg, ssaResult, allIgnores, ssautil.NewLocalCache(ssaResult))
}

// CheckAnalyzersWithSSA runs analyzers on a given package using an existing SSA result.
func (gosec *Analyzer) CheckAnalyzersWithSSA(pkg *packages.Package, ssaResult *buildssa.SSA) {
	issues, stats := gosec.checkAnalyzersWithSSA(pkg, ssaResult, gosec.context.Ignores)
	gosec.issues = append(gosec.issues, issues...)
	gosec.stats.Merge(stats)
}

// checkAnalyzersWithSSA runs analyzers on a given package using an existing SSA result (Stateless API).
func (gosec *Analyzer) checkAnalyzersWithSSA(pkg *packages.Package, ssaResult *buildssa.SSA, allIgnores ignores) ([]*issue.Issue, *Metrics) {
	return gosec.runWithCache(pkg, ssaResult, allIgnores, ssautil.NewPackageAnalysisCache(ssaResult))
}

func (gosec *Analyzer) runWithCache(pkg *packages.Package, ssaResult *buildssa.SSA, allIgnores ignores, sharedCache *ssautil.PackageAnalysisCache) ([]*issue.Issue, *Metrics) {
	ssaAnalyzerResult := &ssautil.SSAAnalyzerResult{
		Config: gosec.Config(),
		Logger: gosec.logger,
		SSA:    ssaResult,
		Shared: sharedCache,
	}

	generatedFiles := gosec.generatedFiles(pkg)
	issues := make([]*issue.Issue, 0)
	stats := &Metrics{}
	analyzerRuns := make([][]*issue.Issue, len(gosec.analyzerSet.Analyzers))

	runner := errgroup.Group{}
	runner.SetLimit(max(gosec.concurrency, 1))

	for index, analyzer := range gosec.analyzerSet.Analyzers {
		runner.Go(func() error {
			pass := &analysis.Pass{
				Analyzer:     analyzer,
				Fset:         pkg.Fset,
				Files:        pkg.Syntax,
				OtherFiles:   pkg.OtherFiles,
				IgnoredFiles: pkg.IgnoredFiles,
				Pkg:          pkg.Types,
				TypesInfo:    pkg.TypesInfo,
				TypesSizes:   pkg.TypesSizes,
				ResultOf: map[*analysis.Analyzer]any{
					buildssa.Analyzer: ssaAnalyzerResult,
				},
				Report:            func(d analysis.Diagnostic) {},
				ImportObjectFact:  nil,
				ExportObjectFact:  nil,
				ImportPackageFact: nil,
				ExportPackageFact: nil,
				AllObjectFacts:    nil,
				AllPackageFacts:   nil,
			}

			result, err := pass.Analyzer.Run(pass)
			if err != nil {
				gosec.logger.Printf("Error running analyzer %s: %s\n", analyzer.Name, err)
				return nil
			}

			if result == nil {
				return nil
			}

			if passIssues, ok := result.([]*issue.Issue); ok {
				analyzerRuns[index] = passIssues
			}

			return nil
		})
	}

	if err := runner.Wait(); err != nil {
		gosec.logger.Printf("Error waiting for analyzers: %s\n", err)
	}

	for _, passIssues := range analyzerRuns {
		for _, iss := range passIssues {
			if gosec.excludeGenerated {
				if _, ok := generatedFiles[iss.File]; ok {
					continue
				}
			}

			// issue filtering logic
			issues = gosec.updateIssues(iss, issues, stats, allIgnores)
		}
	}
	return issues, stats
}

func (gosec *Analyzer) generatedFiles(pkg *packages.Package) map[string]bool {
	generatedFiles := map[string]bool{}
	for _, file := range pkg.Syntax {
		if ast.IsGenerated(file) {
			fp := pkg.Fset.File(file.Pos())
			if fp == nil {
				// skip files which cannot be located
				continue
			}
			generatedFiles[fp.Name()] = true
		}
	}
	return generatedFiles
}

// buildSSA runs the SSA pass which builds the SSA representation of the package. It handles gracefully any panic.
func (gosec *Analyzer) buildSSA(pkg *packages.Package) (*buildssa.SSA, error) {
	defer func() {
		if r := recover(); r != nil {
			gosec.logger.Printf(
				"Panic when running SSA analyzer on package: %s. Panic: %v\nStack trace:\n%s",
				pkg.Name, r, debug.Stack(),
			)
		}
	}()
	if pkg == nil {
		return nil, ErrNilPackage
	}
	if pkg.Types == nil {
		return nil, fmt.Errorf("package %s has no type information (compilation failed?)", pkg.Name)
	}
	if pkg.TypesInfo == nil {
		return nil, fmt.Errorf("%w: %s", ErrNoPackageTypeInfo, pkg.Name)
	}
	if pkg.IllTyped {
		return nil, fmt.Errorf("package %s has type errors, skipping SSA analysis", pkg.Name)
	}
	pass := &analysis.Pass{
		Fset:             pkg.Fset,
		Files:            pkg.Syntax,
		OtherFiles:       pkg.OtherFiles,
		IgnoredFiles:     pkg.IgnoredFiles,
		Pkg:              pkg.Types,
		TypesInfo:        pkg.TypesInfo,
		TypesSizes:       pkg.TypesSizes,
		ResultOf:         make(map[*analysis.Analyzer]any),
		Report:           func(d analysis.Diagnostic) {},
		ImportObjectFact: func(obj types.Object, fact analysis.Fact) bool { return false },
		ExportObjectFact: func(obj types.Object, fact analysis.Fact) {},
	}

	pass.Analyzer = inspect.Analyzer
	i, err := inspect.Analyzer.Run(pass)
	if err != nil {
		return nil, fmt.Errorf("running inspect analysis: %w", err)
	}
	pass.ResultOf[inspect.Analyzer] = i

	pass.Analyzer = ctrlflow.Analyzer
	cf, err := ctrlflow.Analyzer.Run(pass)
	if err != nil {
		return nil, fmt.Errorf("running control flow analysis: %w", err)
	}
	pass.ResultOf[ctrlflow.Analyzer] = cf

	pass.Analyzer = buildssa.Analyzer
	result, err := buildssa.Analyzer.Run(pass)
	if err != nil {
		return nil, fmt.Errorf("running SSA analysis: %w", err)
	}

	ssaResult, ok := result.(*buildssa.SSA)
	if !ok {
		return nil, fmt.Errorf("unexpected SSA analysis result type: %T", result)
	}
	return ssaResult, nil
}

// ParseErrors parses errors from the package and returns them as a map.
func ParseErrors(pkg *packages.Package) (map[string][]Error, error) {
	if len(pkg.Errors) == 0 {
		return nil, nil
	}
	errs := make(map[string][]Error)
	posRegexp := regexp.MustCompile(`^(.*?)(?::(\w+))?(?::(\w+))?$`)
	for _, pkgErr := range pkg.Errors {
		matches := posRegexp.FindStringSubmatch(pkgErr.Pos)
		file := pkgErr.Pos
		var err error
		var line, column int
		if len(matches) > 0 {
			file = matches[1]
			file = strings.TrimSuffix(file, ":")
			if len(matches) > 2 && matches[2] != "" {
				if line, err = strconv.Atoi(matches[2]); err != nil {
					return nil, fmt.Errorf("parsing line: %w", err)
				}
			}
			if len(matches) > 3 && matches[3] != "" {
				if column, err = strconv.Atoi(matches[3]); err != nil {
					return nil, fmt.Errorf("parsing column: %w", err)
				}
			}
		}
		msg := strings.TrimSpace(pkgErr.Msg)
		newErr := NewError(line, column, msg)
		errs[file] = append(errs[file], *newErr)
	}
	return errs, nil
}

// AppendError appends an error to the file errors
func (gosec *Analyzer) AppendError(file string, err error) {
	// Do not report the error for empty packages (e.g. files excluded from build with a tag)
	var noGoErr *build.NoGoError
	if errors.As(err, &noGoErr) {
		return
	}
	errors := make([]Error, 0)
	if ferrs, ok := gosec.errors[file]; ok {
		errors = ferrs
	}
	ferr := NewError(0, 0, err.Error())
	errors = append(errors, *ferr)
	gosec.errors[file] = errors
}

// appendErrorAt appends an error tied to a specific source location.
func (gosec *Analyzer) appendErrorAt(file string, line, column int, err error) {
	errs := gosec.errors[file]
	errs = append(errs, *NewError(line, column, err.Error()))
	gosec.errors[file] = errs
}

// noSecDirective is a single `#nosec` or `//gosec:disable` directive.
type noSecDirective struct {
	group *ast.CommentGroup // comment group which contains the directive
	args  string            // text after the directive: rule IDs and justification
}

// findNoSecDirectives returns every `#nosec` and `//gosec:disable` directive of the comment groups.
// A directive has to be at the beginning of a line. The lines after a `#nosec` tag are part of its
// arguments until the next tag.
func findNoSecDirectives(groups []*ast.CommentGroup, noSecDefaultTag, noSecAlternativeTag string) []noSecDirective {
	var directives []noSecDirective
	for _, group := range groups {
		first := len(directives)
		for line := range strings.Lines(group.Text()) {
			if args, found := cutNoSecTag(line, noSecDefaultTag, noSecAlternativeTag); found {
				directives = append(directives, noSecDirective{group: group, args: args})
			} else if len(directives) > first {
				directives[len(directives)-1].args += line
			}
		}

		// group.Text() drops directive comments, check them individually
		for _, c := range group.List {
			if after, ok := strings.CutPrefix(c.Text, directivePrefix); ok {
				if len(after) == 0 || after[0] == ' ' {
					directives = append(directives, noSecDirective{group: group, args: strings.TrimSpace(after)})
				}
			}
		}
	}
	return directives
}

// cutNoSecTag returns the text after the nosec tag if the line begins with one of the tags.
func cutNoSecTag(line string, tags ...string) (string, bool) {
	line = strings.TrimLeft(line, " \t")
	for _, tag := range tags {
		if args, found := strings.CutPrefix(line, tag); found {
			return args, true
		}
	}
	return "", false
}

// noSecSuppression holds the rules suppressed by a nosec directive.
type noSecSuppression struct {
	group *ast.CommentGroup
	rules map[string]issue.SuppressionInfo
}

// astVisitor implements ast.Visitor for per-file rule checking and issue collection.
type astVisitor struct {
	gosec *Analyzer
	// ruleset is a package-local RuleSet built fresh by buildPackageRuleset
	// for each concurrent package walk. It is non-nil when invoked through
	// the normal Process → checkRules path and nil when the public CheckRules
	// API is called directly (falling back to the shared gosec.ruleset).
	ruleset           *RuleSet
	context           *Context
	issues            []*issue.Issue
	stats             *Metrics
	ignoreNosec       bool
	showIgnored       bool
	trackSuppressions bool
}

// activeRuleset returns the package-local ruleset when available, falling back
// to the shared analyzer ruleset for direct CheckRules callers.
func (v *astVisitor) activeRuleset() *RuleSet {
	if v.ruleset != nil {
		return v.ruleset
	}
	return &v.gosec.ruleset
}

func (v *astVisitor) Visit(n ast.Node) ast.Visitor {
	switch i := n.(type) {
	case *ast.File:
		v.context.Imports.TrackFile(i)
	}

	for _, rule := range v.activeRuleset().RegisteredFor(n) {
		issue, err := rule.Match(n, v.context)
		if err != nil {
			file, line := GetLocation(n, v.context)
			file = path.Base(file)
			v.gosec.logger.Printf("Rule error: %v => %s (%s:%d)\n", reflect.TypeOf(rule), err, file, line)
		}
		v.issues = v.gosec.updateIssues(issue, v.issues, v.stats, v.context.Ignores)
	}
	return v
}

// updateIgnores parses comments to find and update ignored rules.
func (v *astVisitor) updateIgnores() {
	if v.ignoreNosec {
		return
	}
	// NoSecTag always adds '#', including for custom tags. Keep the whole
	// group for parsing so multi-line justifications are preserved.
	var nodes []ast.Node
	for node, groups := range v.context.Comments {
		if slices.ContainsFunc(groups, mayHaveDirective) {
			nodes = append(nodes, node)
		}
	}
	// Keep tracked suppression justifications in source order.
	slices.SortFunc(nodes, func(a, b ast.Node) int {
		return cmp.Or(cmp.Compare(a.Pos(), b.Pos()), cmp.Compare(a.End(), b.End()))
	})
	for _, c := range nodes {
		v.updateIgnoredRulesForNode(c)
	}
}

func mayHaveDirective(group *ast.CommentGroup) bool {
	for _, c := range group.List {
		if strings.Contains(c.Text, "#") || strings.HasPrefix(c.Text, directivePrefix) {
			return true
		}
	}
	return false
}

// adjustedFilename returns the file name that issue.New reports for pos, with //line directives applied.
func adjustedFilename(file *token.File, pos token.Pos) string {
	if name := file.Position(pos).Filename; name != "" {
		return name
	}
	return file.Name()
}

// updateIgnoredRulesForNode parses comments for a specific node and updates ignored rules.
func (v *astVisitor) updateIgnoredRulesForNode(n ast.Node) {
	for _, suppression := range v.ignore(n) {
		if v.context.Ignores == nil {
			v.context.Ignores = newIgnores()
		}

		// Calculate the range to include both the node and the comment group
		// This handles cases where the comment is associated with a subsequent node
		// but we still want to ignore the line where the comment is located.
		startPos := min(n.Pos(), suppression.group.Pos())
		endPos := max(n.End(), suppression.group.End())

		startLine := v.context.FileSet.File(startPos).Line(startPos)
		endLine := v.context.FileSet.File(endPos).Line(endPos)
		line := strconv.Itoa(startLine)
		if startLine != endLine {
			line = fmt.Sprintf("%d-%d", startLine, endLine)
		}
		v.context.Ignores.add(
			adjustedFilename(v.context.FileSet.File(startPos), startPos),
			line,
			suppression.rules,
		)
	}
}

// ignore returns the rules suppressed by each nosec directive in the comments of a node.
func (v *astVisitor) ignore(n ast.Node) []noSecSuppression {
	groups, ok := v.context.Comments[n]
	if !ok {
		return nil
	}

	noSecDefaultTag, err := v.gosec.config.GetGlobal(Nosec)
	if err != nil {
		noSecDefaultTag = NoSecTag(string(Nosec))
	} else {
		noSecDefaultTag = NoSecTag(noSecDefaultTag)
	}
	noSecAlternativeTag, err := v.gosec.config.GetGlobal(NoSecAlternative)
	if err != nil {
		noSecAlternativeTag = noSecDefaultTag
	} else {
		noSecAlternativeTag = NoSecTag(noSecAlternativeTag)
	}

	requireRules, _ := v.gosec.config.IsGlobalEnabled(NoSecRequireRules)
	requireJustification, _ := v.gosec.config.IsGlobalEnabled(NoSecRequireJustification)

	var suppressions []noSecSuppression
	for _, d := range findNoSecDirectives(groups, noSecDefaultTag, noSecAlternativeTag) {
		group, args := d.group, d.args
		v.stats.NumNosec++

		justification := ""
		hasJustificationDelim := false
		if idx := strings.Index(args, "--"); idx > -1 {
			hasJustificationDelim = true
			justification = strings.TrimSpace(strings.TrimLeft(args[idx+2:], "-"))
			args = args[:idx]
		}

		directive := strings.TrimSpace(args)
		ignores := make(map[string]issue.SuppressionInfo)
		suppression := issue.SuppressionInfo{
			Kind:          "inSource",
			Justification: justification,
		}

		// Manually parse identifiers starting with 'G' followed by 3 digits.
		// A directive that is empty or equals the legacy "block" keyword
		// suppresses all rules.
		if len(directive) != 0 && directive != "block" {
			for i := 0; i < len(directive); {
				if directive[i] == 'G' && i+4 <= len(directive) {
					ruleID := directive[i : i+4]
					valid := true
					for j := 1; j < 4; j++ {
						if directive[i+j] < '0' || directive[i+j] > '9' {
							valid = false
							break
						}
					}
					if valid {
						ignores[ruleID] = suppression
						i += 4
						continue
					}
				}
				i++
			}
		}

		naked := len(ignores) == 0
		justificationMissing := !hasJustificationDelim || justification == ""

		if requireRules && naked {
			v.reportInvalidDirective(group, "missing rule ID (e.g. G401); naked #nosec / //gosec:disable is disallowed by -nosec-require-rules")
			continue
		}
		if requireJustification && justificationMissing {
			v.reportInvalidDirective(group, "missing justification (expected `-- <reason>`); required by -nosec-require-justification")
			continue
		}

		if naked {
			// A naked directive does not widen the rule list of an earlier one.
			if len(suppressions) > 0 {
				continue
			}
			ignores[aliasOfAllRules] = suppression
		}
		suppressions = append(suppressions, noSecSuppression{group: group, rules: ignores})
	}
	return suppressions
}

// reportInvalidDirective records an error for a malformed nosec directive so
// it surfaces in reports without suppressing any findings.
func (v *astVisitor) reportInvalidDirective(group *ast.CommentGroup, reason string) {
	tokFile := v.context.FileSet.File(group.Pos())
	if tokFile == nil {
		return
	}
	pos := tokFile.Position(group.Pos())
	v.gosec.appendErrorAt(adjustedFilename(tokFile, group.Pos()), pos.Line, pos.Column,
		fmt.Errorf("invalid nosec directive: %s", reason))
}

// updateIssues updates the issues list with the given issue, handling suppressions.
func (gosec *Analyzer) updateIssues(issue *issue.Issue, issues []*issue.Issue, stats *Metrics, allIgnores ignores) []*issue.Issue {
	if issue != nil {
		suppressions, ignored := getSuppressions(allIgnores, issue.File, issue.Line, issue.RuleID, gosec.ruleset, gosec.analyzerSet)
		if gosec.showIgnored {
			issue.NoSec = ignored
		}
		if !ignored || !gosec.showIgnored {
			stats.NumFound++
		}
		if ignored && gosec.trackSuppressions {
			issue.WithSuppressions(suppressions)
			issues = append(issues, issue)
		} else if !ignored || gosec.showIgnored || gosec.ignoreNosec {
			issues = append(issues, issue)
		}
	}
	return issues
}

// getSuppressions returns the suppressions for a given issue location and rule ID.
func getSuppressions(ignores ignores, file, line, ruleID string, ruleset RuleSet, analyzerSet *analyzers.AnalyzerSet) ([]issue.SuppressionInfo, bool) {
	ignoredRules := ignores.get(file, line)
	generalSuppressions, generalIgnored := ignoredRules[aliasOfAllRules]
	ruleSuppressions, ruleIgnored := ignoredRules[ruleID]
	ignored := generalIgnored || ruleIgnored
	suppressions := append(generalSuppressions, ruleSuppressions...)

	// Track external suppressions of this rule.
	if ruleset.IsRuleSuppressed(ruleID) || analyzerSet.IsSuppressed(ruleID) {
		ignored = true
		suppressions = append(suppressions, issue.SuppressionInfo{
			Kind:          "external",
			Justification: externalSuppressionJustification,
		})
	}
	return suppressions, ignored
}

// Report returns the current issues discovered and the metrics about the scan
func (gosec *Analyzer) Report() ([]*issue.Issue, *Metrics, map[string][]Error) {
	return gosec.issues, gosec.stats, gosec.errors
}

// Reset clears state such as context, issues and metrics from the configured analyzer
func (gosec *Analyzer) Reset() {
	gosec.context = &Context{}
	gosec.issues = make([]*issue.Issue, 0, 16)
	gosec.stats = &Metrics{}
	gosec.ruleset = NewRuleSet()
	gosec.ruleBuilders = nil
	gosec.ruleSuppressed = nil
	gosec.analyzerSet = analyzers.NewAnalyzerSet()
}
