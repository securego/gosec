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
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"

	"github.com/securego/gosec/v2"
	"github.com/securego/gosec/v2/analyzers"
	"github.com/securego/gosec/v2/testutils"
)

func TestOpenRedirectFixedLocalPrefixes(t *testing.T) {
	tests := []struct {
		name string
		body string
		want bool
	}{
		{"fixedPath", `target := "/tasks/" + r.FormValue("id")`, false},
		{"fixedQuery", `target := "/proxy?to=" + r.FormValue("next")`, false},
		{"nestedConcat", `target := "/tasks/" + r.FormValue("id") + "?detail=" + r.FormValue("detail")`, false},
		{"fixedVariable", `prefix := "/tasks/"; target := prefix + r.FormValue("id")`, false},
		{"safeBranches", `target := "/tasks/" + r.FormValue("id"); if r.FormValue("kind") == "user" { target = "/users/" + r.FormValue("id") }`, false},
		{"stringType", `type path string; target := string(path("/tasks/") + path(r.FormValue("id")))`, false},
		{"directInput", `target := r.FormValue("next")`, true},
		{"emptyPrefix", `target := "" + r.FormValue("next")`, true},
		{"singleSlash", `target := "/" + r.FormValue("next")`, true},
		{"schemeRelative", `target := "//" + r.FormValue("next")`, true},
		{"backslash", `target := "/\\" + r.FormValue("next")`, true},
		{"tabPrefix", `target := "/\t" + r.FormValue("next")`, true},
		{"newlinePrefix", `target := "/\n" + r.FormValue("next")`, true},
		{"returnPrefix", `target := "/\r" + r.FormValue("next")`, true},
		{"spacePrefix", `target := "/ " + r.FormValue("next")`, true},
		{"dynamicStart", `target := r.FormValue("prefix") + "/tasks/"`, true},
		{"mixedBranches", `target := "/tasks/" + r.FormValue("id"); if r.FormValue("kind") == "other" { target = r.FormValue("next") }`, true},
		{"mixedPrefix", `prefix := "/tasks/"; if r.FormValue("kind") == "other" { prefix = "//" }; target := prefix + r.FormValue("id")`, true},
		{"loopCarriedInput", `target := r.FormValue("next"); for r.FormValue("again") == "yes" { target += r.FormValue("suffix") }`, true},
	}

	var source strings.Builder
	source.WriteString("package sample\nimport \"net/http\"\n")
	lineToCase := make(map[int]int, len(tests))
	for i, tt := range tests {
		fmt.Fprintf(&source, "func %s(w http.ResponseWriter, r *http.Request) {\n%s\n", tt.name, tt.body)
		lineToCase[strings.Count(source.String(), "\n")+1] = i
		source.WriteString("http.Redirect(w, r, target, http.StatusSeeOther)\n}\n")
	}
	pkg := testutils.NewTestPackage()
	if pkg == nil {
		t.Fatal("failed to create temporary test package")
	}
	defer pkg.Close()
	pkg.AddFile("redirect.go", source.String())
	if err := pkg.Build(); err != nil {
		t.Fatal(err)
	}
	if n := pkg.PrintErrors(); n != 0 {
		t.Fatalf("fixture has %d build errors", n)
	}
	scanner := gosec.NewAnalyzer(gosec.NewConfig(), false, false, false, 1, log.New(io.Discard, "", 0))
	scanner.LoadAnalyzers(analyzers.Generate(false, analyzers.NewAnalyzerFilter(false, "G710")).AnalyzersInfo())
	if err := scanner.Process(nil, pkg.Path); err != nil {
		t.Fatal(err)
	}
	findings, _, _ := scanner.Report()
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
		if got[i] {
			t.Errorf("duplicate finding for %s", tests[i].name)
		}
		got[i] = true
	}
	for i, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got[i] != tt.want {
				t.Errorf("G710 finding = %t, want %t", got[i], tt.want)
			}
		})
	}
}

func TestFixedLocalRedirectLocation(t *testing.T) {
	base, err := url.Parse("https://app.example.test/start")
	if err != nil {
		t.Fatal(err)
	}
	for _, prefix := range []string{"/tasks/", "/proxy?to=", "/x", "/."} {
		for _, suffix := range []string{"123", "//other.example.test", "https://other.example.test", "\\other.example.test", "../../other.example.test", "%2f%2fother.example.test", "?next=//other.example.test"} {
			t.Run(prefix+suffix, func(t *testing.T) {
				recorder := httptest.NewRecorder()
				request := httptest.NewRequest(http.MethodGet, base.String(), nil)
				http.Redirect(recorder, request, prefix+suffix, http.StatusSeeOther)
				location := recorder.Header().Get("Location")
				parsed, err := url.Parse(location)
				if err != nil {
					t.Fatalf("invalid Location %q: %v", location, err)
				}
				resolved := base.ResolveReference(parsed)
				if resolved.Scheme != base.Scheme || resolved.Host != base.Host {
					t.Fatalf("target %q resolved off-origin to %s", prefix+suffix, resolved)
				}
			})
		}
	}
}
