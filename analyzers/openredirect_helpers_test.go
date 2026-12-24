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

package analyzers_test

import (
	"io"
	"log"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/securego/gosec/v2"
	"github.com/securego/gosec/v2/analyzers"
)

// helperSources are redirect target helpers that live in the caller's package
// (unexported) and in another package of the same module (exported).
const localHelpers = `
func taskPath(id string) string {
	q := url.Values{"detail": {id}}
	return "/tasks?" + q.Encode()
}

func fixed(id string) string    { return "/tasks/" + id }
func empty(id string) string    { return "" + id }
func slash(id string) string    { return "/" + id }
func double(id string) string   { return "//" + id }
func back(id string) string     { return "/\\" + id }
func ident(id string) string    { return id }
func wrap(s string) string      { return s }
func nested(id string) string   { return wrap("/nested/" + id) }
func choose(id string, b bool) string {
	if b {
		return "/a/" + id
	}
	return "//" + id
}
func pair(id string) (string, string) { return "/pair/" + id, id }
`

const remoteHelpers = `
package hrefs

import "net/url"

func TaskPath(id string) string {
	q := url.Values{"detail": {id}}
	return "/tasks?" + q.Encode()
}

func Fixed(id string) string    { return "/tasks/" + id }
func Empty(id string) string    { return "" + id }
func Slash(id string) string    { return "/" + id }
func Double(id string) string   { return "//" + id }
func Back(id string) string     { return "/\\" + id }
func Ident(id string) string    { return id }
func Wrap(s string) string      { return s }
func Nested(id string) string   { return Wrap("/nested/" + id) }
func Choose(id string, b bool) string {
	if b {
		return "/a/" + id
	}
	return "//" + id
}
func Pair(id string) (string, string) { return "/pair/" + id, id }

type Builder struct{}

func (b Builder) Path(id string) string { return "/built/" + id }
`

func TestOpenRedirectHelperPrefixes(t *testing.T) {
	tests := []struct {
		name string
		body string
		want bool
	}{
		// Issue #1874: the same helper must get the same verdict in both packages.
		{"localTaskPath", `target := taskPath(r.PathValue("id"))`, false},
		{"remoteTaskPath", `target := hrefs.TaskPath(r.PathValue("id"))`, false},
		{"localFixed", `target := fixed(r.PathValue("id"))`, false},
		{"remoteFixed", `target := hrefs.Fixed(r.PathValue("id"))`, false},
		{"inlineFixed", `target := "/tasks/" + r.PathValue("id")`, false},

		// Prefixes that can still change the host or scheme stay reportable.
		{"inlineEmpty", `target := "" + r.FormValue("next")`, true},
		{"inlineSlash", `target := "/" + r.FormValue("next")`, true},
		{"inlineDouble", `target := "//" + r.FormValue("next")`, true},
		{"inlineBackslash", `target := "/\\" + r.FormValue("next")`, true},
		{"localEmpty", `target := empty(r.FormValue("next"))`, true},
		{"localSlash", `target := slash(r.FormValue("next"))`, true},
		{"localDouble", `target := double(r.FormValue("next"))`, true},
		{"localBackslash", `target := back(r.FormValue("next"))`, true},
		{"remoteEmpty", `target := hrefs.Empty(r.FormValue("next"))`, true},
		{"remoteSlash", `target := hrefs.Slash(r.FormValue("next"))`, true},
		{"remoteDouble", `target := hrefs.Double(r.FormValue("next"))`, true},
		{"remoteBackslash", `target := hrefs.Back(r.FormValue("next"))`, true},
		{"localIdent", `target := ident(r.FormValue("next"))`, true},
		{"remoteIdent", `target := hrefs.Ident(r.FormValue("next"))`, true},

		// A helper that returns its parameter takes the prefix of the argument.
		{"localWrapSafe", `target := wrap("/ok/" + r.FormValue("next"))`, false},
		{"localWrapUnsafe", `target := wrap("/" + r.FormValue("next"))`, true},
		{"remoteWrapSafe", `target := hrefs.Wrap("/ok/" + r.FormValue("next"))`, false},
		{"remoteWrapUnsafe", `target := hrefs.Wrap(r.FormValue("next"))`, true},
		{"remoteNested", `target := hrefs.Nested(r.FormValue("next"))`, false},

		// Every return path must be local.
		{"remoteChoose", `target := hrefs.Choose(r.FormValue("next"), true)`, true},

		// Tuple results are checked individually.
		{"remotePairFirst", `target, _ := hrefs.Pair(r.FormValue("next"))
	http.Redirect(w, r, target, http.StatusSeeOther)`, false},
		{"remotePairSecond", `_, target := hrefs.Pair(r.FormValue("next"))
	http.Redirect(w, r, target, http.StatusSeeOther)`, true},

		// Methods of imported types.
		{"remoteMethod", `target := hrefs.Builder{}.Path(r.FormValue("next"))`, false},

		// Calls through function values are not resolved and stay reportable.
		{"remoteFuncValue", `f := hrefs.Slash
	target := f(r.FormValue("next"))`, true},
	}

	var source strings.Builder
	source.WriteString("package redirect\n\nimport (\n\t\"net/http\"\n\t\"net/url\"\n\n\t\"example.com/issue1874/hrefs\"\n)\n")
	source.WriteString(localHelpers)
	lineToCase := make(map[int]int, len(tests))
	for i, tt := range tests {
		source.WriteString("\nfunc " + tt.name + "(w http.ResponseWriter, r *http.Request) {\n")
		if strings.Contains(tt.body, "http.Redirect") {
			source.WriteString(tt.body + "\n}\n")
			lineToCase[strings.Count(source.String(), "\n")-1] = i
			continue
		}
		source.WriteString(tt.body + "\n")
		lineToCase[strings.Count(source.String(), "\n")+1] = i
		source.WriteString("http.Redirect(w, r, target, http.StatusSeeOther)\n}\n")
	}

	root := t.TempDir()
	for dir, files := range map[string]map[string]string{
		root:                         {"go.mod": "module example.com/issue1874\n\ngo 1.21\n"},
		filepath.Join(root, "hrefs"): {"hrefs.go": remoteHelpers},
		filepath.Join(root, "redirect"): {
			"redirect.go": source.String(),
		},
	} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		for name, content := range files {
			if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
				t.Fatal(err)
			}
		}
	}

	scanner := gosec.NewAnalyzer(gosec.NewConfig(), false, false, false, 1, log.New(io.Discard, "", 0))
	scanner.LoadAnalyzers(analyzers.Generate(false, analyzers.NewAnalyzerFilter(false, "G710")).AnalyzersInfo())
	if err := scanner.Process(nil, filepath.Join(root, "redirect")); err != nil {
		t.Fatal(err)
	}
	findings, _, errs := scanner.Report()
	if len(errs) != 0 {
		t.Fatalf("analysis errors: %v", errs)
	}
	got := make(map[int]bool)
	for _, finding := range findings {
		line, err := strconv.Atoi(finding.Line)
		if err != nil || finding.RuleID != "G710" {
			t.Fatalf("unexpected finding: %+v", finding)
		}
		i, ok := lineToCase[line]
		if !ok {
			t.Fatalf("unexpected finding at line %d: %+v", line, finding)
		}
		got[i] = true
	}
	for i, tt := range tests {
		if got[i] != tt.want {
			t.Errorf("%s: G710 finding = %t, want %t", tt.name, got[i], tt.want)
		}
	}
}
