package gosec

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"log"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"testing"

	"golang.org/x/tools/go/packages"

	"github.com/securego/gosec/v2/issue"
)

func BenchmarkUpdateIgnores(b *testing.B) {
	fset := token.NewFileSet()
	file := fset.AddFile("example.go", -1, 20000)
	comments := make(ast.CommentMap)
	for i := range 500 {
		pos := file.Pos(i * 40)
		text := "// ordinary documentation"
		if i == 250 {
			text = "// #nosec G101 -- test fixture"
		}
		comments[&ast.Ident{NamePos: pos, Name: "x"}] = []*ast.CommentGroup{{List: []*ast.Comment{{Slash: pos + 2, Text: text}}}}
	}
	visitor := &astVisitor{
		gosec:   NewAnalyzer(NewConfig(), false, false, false, 1, nil),
		context: &Context{FileSet: fset, Comments: comments},
		stats:   &Metrics{},
	}
	b.ReportAllocs()
	for b.Loop() {
		visitor.context.Ignores = nil
		visitor.updateIgnores()
	}
	if visitor.stats.NumNosec != b.N {
		b.Fatalf("got %d directives, want %d", visitor.stats.NumNosec, b.N)
	}
}

func TestIgnoresNestedRanges(t *testing.T) {
	t.Parallel()

	outer := issue.SuppressionInfo{Kind: "inSource", Justification: "outer directive"}
	inner := issue.SuppressionInfo{Kind: "inSource", Justification: "inner directive"}
	for _, innerRule := range []string{"G304", aliasOfAllRules} {
		for _, order := range []struct {
			name    string
			reverse bool
		}{
			{name: "outer first"},
			{name: "inner first", reverse: true},
		} {
			t.Run(innerRule+"/"+order.name, func(t *testing.T) {
				ignores := newIgnores()
				addOuter := func() {
					ignores.add("test.go", "9-37", map[string]issue.SuppressionInfo{"G101": outer})
				}
				addInner := func() {
					ignores.add("test.go", "24", map[string]issue.SuppressionInfo{innerRule: inner})
				}
				if order.reverse {
					addInner()
					addOuter()
				} else {
					addOuter()
					addInner()
				}

				both := map[string][]issue.SuppressionInfo{"G101": {outer}, innerRule: {inner}}
				outerOnly := map[string][]issue.SuppressionInfo{"G101": {outer}}
				none := map[string][]issue.SuppressionInfo{}
				for _, tt := range []struct {
					name string
					file string
					line string
					want map[string][]issue.SuppressionInfo
				}{
					{name: "outer finding", file: "test.go", line: "10-37", want: both},
					{name: "inner finding", file: "test.go", line: "24", want: both},
					{name: "outside inner range", file: "test.go", line: "15", want: outerOnly},
					{name: "start boundary", file: "test.go", line: "9", want: outerOnly},
					{name: "end boundary", file: "test.go", line: "37", want: outerOnly},
					{name: "before ranges", file: "test.go", line: "8", want: none},
					{name: "after ranges", file: "test.go", line: "38", want: none},
					{name: "partial overlap", file: "test.go", line: "30-40", want: none},
					{name: "other file", file: "other.go", line: "24", want: none},
				} {
					t.Run(tt.name, func(t *testing.T) {
						if got := ignores.get(tt.file, tt.line); !reflect.DeepEqual(got, tt.want) {
							t.Fatalf("unexpected suppressions: got %#v, want %#v", got, tt.want)
						}
					})
				}
			})
		}
	}
}

func TestIgnoresPreservesJustifications(t *testing.T) {
	t.Parallel()

	first := issue.SuppressionInfo{Kind: "inSource", Justification: "first directive"}
	second := issue.SuppressionInfo{Kind: "inSource", Justification: "second directive"}
	for _, line := range []string{"9-37", "24"} {
		t.Run(line, func(t *testing.T) {
			ignores := newIgnores()
			ignores.add("test.go", "9-37", map[string]issue.SuppressionInfo{"G101": first})
			ignores.add("test.go", line, map[string]issue.SuppressionInfo{"G101": second})

			got := ignores.get("test.go", "24")["G101"]
			if len(got) != 2 || !slices.Contains(got, first) || !slices.Contains(got, second) {
				t.Fatalf("expected both justifications, got %#v", got)
			}
		})
	}
}

func TestUpdateIgnoresSourceOrder(t *testing.T) {
	t.Parallel()

	const source = `package test

// #nosec G101 -- outer directive
func example() {
	// #nosec G101 -- inner directive
	println("example")
}
`
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, "test.go", source, parser.ParseComments)
	if err != nil {
		t.Fatal(err)
	}

	visitor := &astVisitor{
		gosec: NewAnalyzer(NewConfig(), false, false, false, 1, log.New(io.Discard, "", 0)),
		context: &Context{
			FileSet:  fset,
			Comments: ast.NewCommentMap(fset, file, file.Comments),
		},
		stats: &Metrics{},
	}
	visitor.updateIgnores()

	want := []issue.SuppressionInfo{
		{Kind: "inSource", Justification: "outer directive"},
		{Kind: "inSource", Justification: "inner directive"},
	}
	if got := visitor.context.Ignores.get("test.go", "6")["G101"]; !reflect.DeepEqual(got, want) {
		t.Fatalf("expected suppressions in source order: got %#v, want %#v", got, want)
	}
}

func TestUpdateIgnoresMultipleDirectives(t *testing.T) {
	t.Parallel()

	why := func(justification string) []issue.SuppressionInfo {
		return []issue.SuppressionInfo{{Kind: "inSource", Justification: justification}}
	}
	for _, tt := range []struct {
		name     string
		above    string
		trailing string
		config   GlobalOption
		want     map[string][]issue.SuppressionInfo
		nosec    int
		errors   int
	}{
		{
			name:  "stacked nosec comments",
			above: "// #nosec G204 -- fixed command\n\t// #nosec G702 -- validated input",
			want:  map[string][]issue.SuppressionInfo{"G204": why("fixed command"), "G702": why("validated input")},
			nosec: 2,
		},
		{
			name:  "stacked gosec:disable directives",
			above: "//gosec:disable G204 -- fixed command\n\t//gosec:disable G702 -- validated input",
			want:  map[string][]issue.SuppressionInfo{"G204": why("fixed command"), "G702": why("validated input")},
			nosec: 2,
		},
		{
			name:  "nosec comment stacked with gosec:disable directive",
			above: "// #nosec G204 -- fixed command\n\t//gosec:disable G702 -- validated input",
			want:  map[string][]issue.SuppressionInfo{"G204": why("fixed command"), "G702": why("validated input")},
			nosec: 2,
		},
		{
			name:     "comment above and at the end of the line",
			above:    "// #nosec G204 -- fixed command",
			trailing: "// #nosec G702 -- validated input",
			want:     map[string][]issue.SuppressionInfo{"G204": why("fixed command"), "G702": why("validated input")},
			nosec:    2,
		},
		{
			name:  "justification over several lines",
			above: "// #nosec G204 -- fixed command,\n\t// see G702 and #nosec in the docs",
			want:  map[string][]issue.SuppressionInfo{"G204": why("fixed command,\nsee G702 and #nosec in the docs")},
			nosec: 1,
		},
		{
			name:  "rules over several lines",
			above: "// #nosec G204\n\t// G702 -- validated input",
			want:  map[string][]issue.SuppressionInfo{"G204": why("validated input"), "G702": why("validated input")},
			nosec: 1,
		},
		{
			name:     "naked directives after a rule list",
			above:    "// #nosec G204 -- fixed command\n\t// #nosec",
			trailing: "//gosec:disable",
			want:     map[string][]issue.SuppressionInfo{"G204": why("fixed command")},
			nosec:    3,
		},
		{
			name:   "second directive without the required justification",
			above:  "// #nosec G204 -- fixed command\n\t// #nosec G702",
			config: NoSecRequireJustification,
			want:   map[string][]issue.SuppressionInfo{"G204": why("fixed command")},
			nosec:  2,
			errors: 1,
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			source := "package test\n\nfunc example() {\n\t" + tt.above + "\n\tprintln(1) " + tt.trailing + "\n\tprintln(2)\n}\n"
			fset := token.NewFileSet()
			file, err := parser.ParseFile(fset, "test.go", source, parser.ParseComments)
			if err != nil {
				t.Fatal(err)
			}

			config := NewConfig()
			if tt.config != "" {
				config.SetGlobal(tt.config, "true")
			}
			visitor := &astVisitor{
				gosec: NewAnalyzer(config, false, false, false, 1, log.New(io.Discard, "", 0)),
				context: &Context{
					FileSet:  fset,
					Comments: ast.NewCommentMap(fset, file, file.Comments),
				},
				stats: &Metrics{},
			}
			visitor.updateIgnores()

			call := file.Decls[0].(*ast.FuncDecl).Body.List[0]
			line := fset.Position(call.Pos()).Line
			if got := visitor.context.Ignores.get("test.go", strconv.Itoa(line)); !reflect.DeepEqual(got, tt.want) {
				t.Errorf("unexpected suppressions: got %#v, want %#v", got, tt.want)
			}
			if got := visitor.context.Ignores.get("test.go", strconv.Itoa(line+1)); len(got) != 0 {
				t.Errorf("expected no suppressions on the next statement, got %#v", got)
			}
			if visitor.stats.NumNosec != tt.nosec {
				t.Errorf("expected NumNosec=%d, got %d", tt.nosec, visitor.stats.NumNosec)
			}
			if got := len(visitor.gosec.errors["test.go"]); got != tt.errors {
				t.Errorf("expected %d errors, got %d", tt.errors, got)
			}
		})
	}
}

func TestCheckRulesCollectsIgnoresFromNonGoFileWithLineDirectives(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	origFile := filepath.Join(dir, "orig.go")
	cacheFile := filepath.Join(dir, "cgo-generated-file")
	generated := `// Code generated by cmd/cgo; DO NOT EDIT.

//line ` + origFile + `:1:1
package repro

func Narrow(n uint64) uint32 {
	return uint32(n) //#nosec G115 // uint64 -> uint32
}

// #nosec G115 -- line above
func NarrowAbove(n uint64) uint32 {
	return uint32(n)
}
`
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, cacheFile, generated, parser.ParseComments)
	if err != nil {
		t.Fatal(err)
	}

	analyzer := NewAnalyzer(NewConfig(), false, false, true, 1, log.New(io.Discard, "", 0))
	issues, stats, collected := analyzer.checkRules(&packages.Package{
		Name:   "repro",
		Fset:   fset,
		Syntax: []*ast.File{file},
	})

	if len(issues) != 0 {
		t.Fatalf("expected no AST rule issues from extensionless file, got %d", len(issues))
	}
	if stats.NumFiles != 0 || stats.NumLines != 0 {
		t.Fatalf("expected extensionless file not to affect file/line stats, got files=%d lines=%d", stats.NumFiles, stats.NumLines)
	}
	if stats.NumNosec != 2 {
		t.Fatalf("expected NumNosec=2, got %d", stats.NumNosec)
	}

	inline := collected.get(origFile, "4")["G115"]
	if len(inline) != 1 || inline[0].Justification != "" {
		t.Fatalf("expected inline suppression at %s:4, got %#v (all: %#v)", origFile, inline, collected)
	}
	above := collected.get(origFile, "9")["G115"]
	if len(above) != 1 || above[0].Justification != "line above" {
		t.Fatalf("expected line-above suppression at %s:9, got %#v", origFile, above)
	}
	if got := collected.get(cacheFile, "7")["G115"]; len(got) != 0 {
		t.Fatalf("expected no suppression keyed by cache path, got %#v", got)
	}
}

func TestCheckRulesMergesIgnoresAcrossFilesMappedToSameName(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	sharedFile := filepath.Join(dir, "shared.go")
	first := `//line ` + sharedFile + `:1:1
package repro

func First(n uint64) uint32 {
	return uint32(n) //#nosec G115 -- first
}
`
	second := `//line ` + sharedFile + `:10:1
package repro

func Second(n uint64) uint32 {
	return uint32(n) //#nosec G115 -- second
}
`
	fset := token.NewFileSet()
	f1, err := parser.ParseFile(fset, filepath.Join(dir, "part1"), first, parser.ParseComments)
	if err != nil {
		t.Fatal(err)
	}
	f2, err := parser.ParseFile(fset, filepath.Join(dir, "part2"), second, parser.ParseComments)
	if err != nil {
		t.Fatal(err)
	}

	analyzer := NewAnalyzer(NewConfig(), false, false, true, 1, log.New(io.Discard, "", 0))
	_, _, collected := analyzer.checkRules(&packages.Package{
		Name:   "repro",
		Fset:   fset,
		Syntax: []*ast.File{f1, f2},
	})

	if got := collected.get(sharedFile, "4")["G115"]; len(got) != 1 || got[0].Justification != "first" {
		t.Fatalf("expected first suppression preserved at %s:4, got %#v (all: %#v)", sharedFile, got, collected)
	}
	if got := collected.get(sharedFile, "13")["G115"]; len(got) != 1 || got[0].Justification != "second" {
		t.Fatalf("expected second suppression preserved at %s:13, got %#v", sharedFile, got)
	}
}
