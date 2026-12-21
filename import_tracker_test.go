package gosec_test

import (
	"go/ast"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	"github.com/securego/gosec/v2"
	"github.com/securego/gosec/v2/testutils"
)

var _ = Describe("Import Tracker", func() {
	Context("when tracking a file", func() {
		It("should parse the imports from file", func() {
			tracker := gosec.NewImportTracker()
			pkg := testutils.NewTestPackage()
			defer pkg.Close()
			pkg.AddFile("foo.go", `
				package foo
				import "fmt"
				func foo() {
				  fmt.Println()
				}
			`)
			err := pkg.Build()
			Expect(err).ShouldNot(HaveOccurred())
			pkgs := pkg.Pkgs()
			Expect(pkgs).Should(HaveLen(1))
			files := pkgs[0].Syntax
			Expect(files).Should(HaveLen(1))
			tracker.TrackFile(files[0])
			Expect(tracker.Imported).Should(Equal(map[string][]string{"fmt": {"fmt"}}))
		})
		It("should parse the named imports from file", func() {
			tracker := gosec.NewImportTracker()
			pkg := testutils.NewTestPackage()
			defer pkg.Close()
			pkg.AddFile("foo.go", `
				package foo
				import fm "fmt"
				func foo() {
				  fm.Println()
				}
			`)
			err := pkg.Build()
			Expect(err).ShouldNot(HaveOccurred())
			pkgs := pkg.Pkgs()
			Expect(pkgs).Should(HaveLen(1))
			files := pkgs[0].Syntax
			Expect(files).Should(HaveLen(1))
			tracker.TrackFile(files[0])
			Expect(tracker.Imported).Should(Equal(map[string][]string{"fmt": {"fm"}}))
		})
		It("should only treat a pure version segment as version information", func() {
			tracker := gosec.NewImportTracker()
			file := &ast.File{Imports: []*ast.ImportSpec{
				{Path: &ast.BasicLit{Value: `"net"`}},
				{Path: &ast.BasicLit{Value: `"golang.org/x/net/ipv4"`}},
				{Path: &ast.BasicLit{Value: `"golang.org/x/net/ipv6"`}},
				{Path: &ast.BasicLit{Value: `"math/rand/v2"`}},
			}}
			tracker.TrackFile(file)
			Expect(tracker.Imported).Should(Equal(map[string][]string{
				"net":                   {"net"},
				"golang.org/x/net/ipv4": {"ipv4"},
				"golang.org/x/net/ipv6": {"ipv6"},
				"math/rand/v2":          {"rand"},
			}))
		})
	})
})
