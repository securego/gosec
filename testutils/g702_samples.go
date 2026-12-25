package testutils

import "github.com/securego/gosec/v2"

// SampleCodeG702 - Command injection via taint analysis
var SampleCodeG702 = []CodeSample{
	{[]string{`
package main

import (
	"net/http"
	"os/exec"
)

func handler(r *http.Request) {
	filename := r.URL.Query().Get("file")
	cmd := exec.Command("cat", filename)
	cmd.Run()
}
`}, 1, gosec.NewConfig()},
	{[]string{`
package main

import (
	"os"
	"os/exec"
)

func dynamicCommand() {
	userInput := os.Args[1]
	exec.Command("sh", "-c", userInput).Run()
}
`}, 1, gosec.NewConfig()},
	{[]string{`
package main

import (
	"os/exec"
)

func safeCommand() {
	// Safe - no user input
	exec.Command("ls", "-la").Run()
}
`}, 0, gosec.NewConfig()},
	{[]string{`
package main

import (
	"net/http"
	"os/exec"
)

func contextOnly(r *http.Request) {
	// Safe - ctx carries no argv; command and args are constants
	exec.CommandContext(r.Context(), "git", "rev-parse", "--show-toplevel").Run()
}
`}, 0, gosec.NewConfig()},
	{[]string{`
package main

import (
	"net/http"
	"os/exec"
)

func contextAndTaintedArg(r *http.Request) {
	// Unsafe - user-controlled argument
	ref := r.URL.Query().Get("ref")
	exec.CommandContext(r.Context(), "git", "checkout", ref).Run()
}
`}, 1, gosec.NewConfig()},
	{[]string{`
package main

import (
	"net/http"
	"os/exec"
)

func contextAndTaintedName(r *http.Request) {
	// Unsafe - user-controlled command name
	bin := r.URL.Query().Get("bin")
	exec.CommandContext(r.Context(), bin, "--version").Run()
}
`}, 1, gosec.NewConfig()},
	{[]string{`
package main

import (
	"net/http"
	"golang.org/x/sys/execabs"
)

func execabsTaintedArg(r *http.Request) {
	filename := r.URL.Query().Get("file")
	execabs.Command("cat", filename).Run()
}
`}, 1, gosec.NewConfig()},
	{[]string{`
package main

import (
	"net/http"
	"golang.org/x/sys/execabs"
)

func execabsTaintedName(r *http.Request) {
	bin := r.URL.Query().Get("bin")
	execabs.CommandContext(r.Context(), bin, "--version").Run()
}
`}, 1, gosec.NewConfig()},
	{[]string{`
package main

import (
	"net/http"
	"golang.org/x/sys/execabs"
)

func execabsContextSafe(r *http.Request) {
	// Safe - ctx carries no argv; command and args are constants
	execabs.CommandContext(r.Context(), "git", "rev-parse", "--show-toplevel").Run()
}
`}, 0, gosec.NewConfig()},
}
