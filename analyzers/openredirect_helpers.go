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
	"go/ast"
	"go/build"
	"go/importer"
	"go/parser"
	"go/token"
	"go/types"
	"os"
	"path/filepath"
	"sync"

	"golang.org/x/tools/go/ssa"
)

// redirectHelperBodies caches SSA built from the source of imported packages,
// whose function bodies are not available in the analyzed program. Keys are
// source directories; values are *helperPackage.
type redirectHelperBodies struct {
	mu    sync.Mutex
	byDir map[string]*helperPackage
}

type helperPackage struct {
	pkg *ssa.Package
}

// functionWithBody returns fn when its body is available, or the equivalent
// function built from the source of an imported package. It returns nil when
// no body can be obtained, so callers fail closed.
func (b *redirectHelperBodies) functionWithBody(fn *ssa.Function) *ssa.Function {
	if fn == nil {
		return nil
	}
	if fn.Origin() != nil {
		fn = fn.Origin()
	}
	if len(fn.Blocks) > 0 {
		return fn
	}
	if fn.Pkg == nil || fn.Pkg.Pkg == nil || fn.Syntax() != nil {
		return nil
	}
	hp := b.load(fn)
	if hp == nil || hp.pkg == nil {
		return nil
	}
	return hp.lookup(fn)
}

func (b *redirectHelperBodies) load(fn *ssa.Function) *helperPackage {
	pos := fn.Prog.Fset.Position(fn.Pos())
	if !pos.IsValid() || pos.Filename == "" {
		return nil
	}
	file := pos.Filename
	if _, err := os.Stat(file); err != nil {
		return nil
	}
	dir := filepath.Dir(file)

	b.mu.Lock()
	if b.byDir == nil {
		b.byDir = make(map[string]*helperPackage)
	}
	if hp, ok := b.byDir[dir]; ok {
		b.mu.Unlock()
		return hp
	}
	b.mu.Unlock()

	hp := buildHelperPackage(dir, fn.Pkg.Pkg.Path(), fn.Prog.Fset)

	b.mu.Lock()
	b.byDir[dir] = hp
	b.mu.Unlock()
	return hp
}

func buildHelperPackage(dir, pkgPath string, fset *token.FileSet) *helperPackage {
	bp, err := build.Default.ImportDir(dir, 0)
	if err != nil {
		return &helperPackage{}
	}
	var files []*ast.File
	for _, name := range bp.GoFiles {
		f, err := parser.ParseFile(fset, filepath.Join(dir, name), nil, parser.SkipObjectResolution)
		if err != nil {
			return &helperPackage{}
		}
		files = append(files, f)
	}
	if len(files) == 0 {
		return &helperPackage{}
	}
	info := &types.Info{
		Types:      make(map[ast.Expr]types.TypeAndValue),
		Defs:       make(map[*ast.Ident]types.Object),
		Uses:       make(map[*ast.Ident]types.Object),
		Instances:  make(map[*ast.Ident]types.Instance),
		Selections: make(map[*ast.SelectorExpr]*types.Selection),
	}
	conf := types.Config{Importer: importer.Default(), Error: func(error) {}}
	pkg, err := conf.Check(pkgPath, fset, files, info)
	if err != nil || pkg == nil {
		return &helperPackage{}
	}
	prog := ssa.NewProgram(fset, ssa.InstantiateGenerics)
	sp := prog.CreatePackage(pkg, files, info, true)
	created := map[*types.Package]bool{pkg: true}
	var createImports func(p *types.Package)
	createImports = func(p *types.Package) {
		for _, imp := range p.Imports() {
			if !created[imp] {
				created[imp] = true
				prog.CreatePackage(imp, nil, nil, true)
				createImports(imp)
			}
		}
	}
	createImports(pkg)
	sp.Build()
	return &helperPackage{pkg: sp}
}

// lookup finds the function in the rebuilt package that corresponds to fn.
func (hp *helperPackage) lookup(fn *ssa.Function) *ssa.Function {
	if recv := fn.Signature.Recv(); recv != nil {
		named := receiverNamed(recv.Type())
		if named == nil {
			return nil
		}
		// Methods are stored on the type, not as package members.
		for _, obj := range namedObjects(hp.pkg, named.Obj().Name()) {
			if m := obj; m != nil && m.Name() == fn.Name() {
				if f := hp.pkg.Prog.FuncValue(m); f != nil && len(f.Blocks) > 0 {
					return f
				}
			}
		}
		return nil
	}
	if member, ok := hp.pkg.Members[fn.Name()].(*ssa.Function); ok && len(member.Blocks) > 0 {
		return member
	}
	return nil
}

func receiverNamed(t types.Type) *types.Named {
	if ptr, ok := t.(*types.Pointer); ok {
		t = ptr.Elem()
	}
	named, _ := t.(*types.Named)
	return named
}

func namedObjects(pkg *ssa.Package, typeName string) []*types.Func {
	obj := pkg.Pkg.Scope().Lookup(typeName)
	named, ok := obj.(*types.TypeName)
	if !ok {
		return nil
	}
	nt, ok := named.Type().(*types.Named)
	if !ok {
		return nil
	}
	var funcs []*types.Func
	for i := 0; i < nt.NumMethods(); i++ {
		funcs = append(funcs, nt.Method(i))
	}
	if ptr := types.NewPointer(nt); ptr != nil {
		ms := types.NewMethodSet(ptr)
		for i := 0; i < ms.Len(); i++ {
			if f, ok := ms.At(i).Obj().(*types.Func); ok {
				funcs = append(funcs, f)
			}
		}
	}
	return funcs
}
