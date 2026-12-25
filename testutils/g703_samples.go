package testutils

import "github.com/securego/gosec/v2"

// SampleCodeG703 - Path traversal via taint analysis
var SampleCodeG703 = []CodeSample{
	// True positive: HTTP request parameter used as file path
	{[]string{`
package main

import (
	"net/http"
	"os"
)

func handler(r *http.Request) {
	path := r.URL.Query().Get("file")
	os.Open(path)
}
`}, 1, gosec.NewConfig()},
	{[]string{`
package main

import (
	"net/http"
	"os"
)

func writeHandler(r *http.Request) {
	filename := r.FormValue("name")
	os.WriteFile(filename, []byte("data"), 0644)
}
`}, 1, gosec.NewConfig()},
	{[]string{`
package main

import (
	"os"
)

func safeOpen() {
	// Safe - no user input
	os.Open("/var/log/app.log")
}
`}, 0, gosec.NewConfig()},
	{[]string{`
package main

import (
	"io/fs"
	"os"
	"path/filepath"
)

func Foo() {
	var docName string
	err := filepath.WalkDir(".", func(fpath string, d fs.DirEntry, err error) error {
		if err == nil {
			if d.Type().IsRegular() {
				docName = d.Name()
			}
		}
		return nil
	})

	if err == nil && docName != "" {
		var f *os.File
		if f, err = os.Open(docName); err == nil {
			defer f.Close()
		}
	}
}
`}, 0, gosec.NewConfig()},
	{[]string{`
package main

import (
	"os"
)

func openFromArgs() {
	if len(os.Args) > 1 {
		os.Open(os.Args[1])
	}
}
`}, 1, gosec.NewConfig()},
	// True positive: filepath.Clean only normalizes, it does not confine the
	// path, so ".." in the user input still traverses out of any prefix.
	{[]string{`
package main

import (
	"net/http"
	"os"
	"path/filepath"
)

func cleanHandler(r *http.Request) {
	raw := r.URL.Query().Get("file")
	cleaned := filepath.Clean(raw)
	os.Open(cleaned)
}
`}, 1, gosec.NewConfig()},
	// True positive: path.Clean has the same normalize-only semantics as
	// filepath.Clean and is likewise not a sanitizer.
	{[]string{`
package main

import (
	"net/http"
	"os"
	"path"
)

func pathCleanHandler(r *http.Request) {
	raw := r.URL.Query().Get("file")
	cleaned := path.Clean(raw)
	os.Open(cleaned)
}
`}, 1, gosec.NewConfig()},
	// True positive: url.PathEscape can be reversed by url.PathUnescape, which
	// restores any traversal components, so it does not sanitize the path.
	{[]string{`
package main

import (
	"net/http"
	"net/url"
	"os"
)

func escapeHandler(r *http.Request) {
	raw := r.URL.Query().Get("file")
	restored, _ := url.PathUnescape(url.PathEscape(raw))
	os.Open(restored)
}
`}, 1, gosec.NewConfig()},
	// Test: path.Base sanitizer
	{[]string{`
package main

import (
	"net/http"
	"os"
	"path"
)

func handler(r *http.Request) {
	userFile := r.FormValue("file")
	safe := path.Base(userFile)
	os.Open(safe)
}
`}, 0, gosec.NewConfig()},
	// True positive: filepath.Abs calls Clean internally, so it inherits the
	// same normalize-only behavior and does not confine the path.
	{[]string{`
package main

import (
	"os"
	"path/filepath"
)

func main() {
	filename := os.Getenv("FILE")
	filename, _ = filepath.Abs(filename)
	os.ReadFile(filename)
}
`}, 1, gosec.NewConfig()},
	// True positive: filepath.Rel does not confine the path either. When the
	// target is outside the base the result starts with "..", so joining it
	// back onto the base reads /etc/passwd for file=/etc/passwd.
	{[]string{`
package main

import (
	"net/http"
	"os"
	"path/filepath"
)

func relHandler(r *http.Request) {
	rel, err := filepath.Rel("/srv/files", r.URL.Query().Get("file"))
	if err != nil {
		return
	}
	os.Open(filepath.Join("/srv/files", rel))
}
`}, 1, gosec.NewConfig()},
	// Test: strconv sanitizer
	{[]string{`
package main

import (
	"net/http"
	"os"
	"strconv"
)

func handler(r *http.Request) {
	id := r.FormValue("id")
	num, _ := strconv.Atoi(id)
	os.Open("/tmp/file" + strconv.Itoa(num))
}
`}, 0, gosec.NewConfig()},
	// True positive: http.ServeFile with user-controlled path
	{[]string{`
package main

import (
	"net/http"
)

func handler(w http.ResponseWriter, r *http.Request) {
	path := r.URL.Query().Get("file")
	http.ServeFile(w, r, path)
}
`}, 1, gosec.NewConfig()},
	// True positive: http.ServeFileFS with user-controlled path
	{[]string{`
package main

import (
	"net/http"
	"os"
)

func handler(w http.ResponseWriter, r *http.Request) {
	name := r.FormValue("name")
	http.ServeFileFS(w, r, os.DirFS("."), name)
}
`}, 1, gosec.NewConfig()},
	// True negative: http.ServeFile with hardcoded path
	{[]string{`
package main

import (
	"net/http"
)

func handler(w http.ResponseWriter, r *http.Request) {
	http.ServeFile(w, r, "static/index.html")
}
`}, 0, gosec.NewConfig()},
	// True negative: os.WriteFile with user-controlled content and a hardcoded path
	{[]string{`
package main

import (
	"net/http"
	"os"
)

func handler(r *http.Request) {
	content := r.FormValue("content")
	os.WriteFile("data/copy.txt", []byte(content), 0o600)
}
`}, 0, gosec.NewConfig()},
	// True negative: ioutil.WriteFile with user-controlled content and a hardcoded path
	{[]string{`
package main

import (
	"io/ioutil"
	"net/http"
)

func handler(r *http.Request) {
	content := r.FormValue("content")
	ioutil.WriteFile("data/copy.txt", []byte(content), 0o600)
}
`}, 0, gosec.NewConfig()},
	// True positive: ioutil.WriteFile with a user-controlled path
	{[]string{`
package main

import (
	"io/ioutil"
	"net/http"
)

func handler(r *http.Request) {
	name := r.FormValue("name")
	ioutil.WriteFile(name, []byte("data"), 0o600)
}
`}, 1, gosec.NewConfig()},
	// True negative: user-controlled content passed to a helper that writes to a hardcoded directory
	{[]string{`
package main

import (
	"net/http"
	"os"
	"path/filepath"
)

func save(dir, text string) error {
	return os.WriteFile(filepath.Join(dir, "copy.txt"), []byte(text), 0o600)
}

func handler(r *http.Request) {
	_ = save("data", r.FormValue("content"))
}
`}, 0, gosec.NewConfig()},
	// True positive: user-controlled directory passed to the same helper
	{[]string{`
package main

import (
	"net/http"
	"os"
	"path/filepath"
)

func save(dir, text string) error {
	return os.WriteFile(filepath.Join(dir, "copy.txt"), []byte(text), 0o600)
}

func handler(r *http.Request) {
	_ = save(r.FormValue("dir"), "data")
}
`}, 1, gosec.NewConfig()},
}
