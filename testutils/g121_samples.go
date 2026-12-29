package testutils

import "github.com/securego/gosec/v2"

// SampleCodeG121 - Unsafe CORS bypass patterns via CrossOriginProtection
var SampleCodeG121 = []CodeSample{
	// Vulnerable: overbroad root bypass
	{[]string{`
package main

import "net/http"

func setup() {
	var cop http.CrossOriginProtection
	cop.AddInsecureBypassPattern("/")
}
`}, 1, gosec.NewConfig()},

	// Vulnerable: overbroad wildcard bypass
	{[]string{`
package main

import "net/http"

func setup() {
	var cop http.CrossOriginProtection
	cop.AddInsecureBypassPattern("/*")
}
`}, 1, gosec.NewConfig()},

	// Vulnerable: user-controlled bypass pattern from request data
	{[]string{`
package main

import "net/http"

func handler(w http.ResponseWriter, r *http.Request) {
	_ = w
	var cop http.CrossOriginProtection
	pattern := r.URL.Query().Get("bypass")
	cop.AddInsecureBypassPattern(pattern)
}
`}, 1, gosec.NewConfig()},

	// Safe: narrow static bypass
	{[]string{`
package main

import "net/http"

func setup() {
	var cop http.CrossOriginProtection
	cop.AddInsecureBypassPattern("/healthz")
}
`}, 0, gosec.NewConfig()},

	// Safe: multiple narrow static bypasses
	{[]string{`
package main

import "net/http"

func setup() {
	var cop http.CrossOriginProtection
	cop.AddInsecureBypassPattern("/status")
	cop.AddInsecureBypassPattern("/metrics")
}
`}, 0, gosec.NewConfig()},
	// Vulnerable: request-derived pattern through a request captured by a closure.
	{[]string{`
package main

import "net/http"

func handler(w http.ResponseWriter, r *http.Request) {
	_ = w
	var cop http.CrossOriginProtection

	run := func() {
		pattern := r.URL.Query().Get("bypass")
		cop.AddInsecureBypassPattern(pattern)
	}

	run()
}
`}, 1, gosec.NewConfig()},

	// Vulnerable: every path for one state-changing method
	{[]string{`
package main

import "net/http"

func setup() {
	var cop http.CrossOriginProtection
	cop.AddInsecureBypassPattern("POST /")
}
`}, 1, gosec.NewConfig()},

	// Vulnerable: wildcard that matches every path
	{[]string{`
package main

import "net/http"

func setup() {
	var cop http.CrossOriginProtection
	cop.AddInsecureBypassPattern("/{path...}")
}
`}, 1, gosec.NewConfig()},

	// Vulnerable: method and wildcard that match every path
	{[]string{`
package main

import "net/http"

func setup() {
	var cop http.CrossOriginProtection
	cop.AddInsecureBypassPattern("DELETE /{path...}")
}
`}, 1, gosec.NewConfig()},

	// Safe: GET, HEAD and OPTIONS are never blocked by CrossOriginProtection
	{[]string{`
package main

import "net/http"

func setup() {
	var cop http.CrossOriginProtection
	cop.AddInsecureBypassPattern("GET /")
	cop.AddInsecureBypassPattern("HEAD /")
	cop.AddInsecureBypassPattern("OPTIONS /{path...}")
}
`}, 0, gosec.NewConfig()},

	// Safe: patterns limited to the root page, one route or one subtree
	{[]string{`
package main

import "net/http"

func setup() {
	var cop http.CrossOriginProtection
	cop.AddInsecureBypassPattern("/{$}")
	cop.AddInsecureBypassPattern("POST /webhook")
	cop.AddInsecureBypassPattern("/static/{path...}")
}
`}, 0, gosec.NewConfig()},
}
