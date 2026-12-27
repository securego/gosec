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
	"io"
	"net/http"
	"os/exec"
)

func runBody(w http.ResponseWriter, r *http.Request) {
	// Unsafe - the command comes from the request body
	body, _ := io.ReadAll(r.Body)
	exec.Command("sh", "-c", string(body)).Run()
}
`}, 1, gosec.NewConfig()},
	{[]string{`
package main

import (
	"bufio"
	"net/http"
	"os/exec"
)

func runBodyLine(w http.ResponseWriter, r *http.Request) {
	// Unsafe - the command is a line of the request body
	scanner := bufio.NewScanner(r.Body)
	scanner.Scan()
	exec.Command("sh", "-c", scanner.Text()).Run()
}
`}, 1, gosec.NewConfig()},
	{[]string{`
package main

import (
	"io"
	"net/http"
	"os/exec"
)

func readBody(r *http.Request) string {
	body, _ := io.ReadAll(r.Body)
	return string(body)
}

func runBodyFromHelper(w http.ResponseWriter, r *http.Request) {
	// Unsafe - a helper returns the request body
	exec.Command("sh", "-c", readBody(r)).Run()
}
`}, 1, gosec.NewConfig()},
	{[]string{`
package main

import (
	"io"
	"net/http"
	"os/exec"
)

type job struct {
	name    string
	command string
}

func newJob(r *http.Request) *job {
	body, _ := io.ReadAll(r.Body)
	return &job{name: "backup", command: string(body)}
}

func runJobCommand(w http.ResponseWriter, r *http.Request) {
	// Unsafe - this field holds the request body
	exec.Command("sh", "-c", newJob(r).command).Run()
}
`}, 1, gosec.NewConfig()},
	{[]string{`
package main

import (
	"io"
	"net/http"
	"os/exec"
)

type job struct {
	name    string
	command string
}

func newJob(r *http.Request) *job {
	body, _ := io.ReadAll(r.Body)
	return &job{name: "backup", command: string(body)}
}

func runJobName(w http.ResponseWriter, r *http.Request) {
	// Safe - this field is a constant
	exec.Command("echo", newJob(r).name).Run()
}
`}, 0, gosec.NewConfig()},
	{[]string{`
package main

import (
	"io"
	"net/http"
	"os/exec"
	"strings"
)

func runConstantReader(w http.ResponseWriter, r *http.Request) {
	// Safe - the reader holds a constant, not the request body
	var source io.ReadCloser = io.NopCloser(strings.NewReader("status"))
	command, _ := io.ReadAll(source)
	exec.Command("git", string(command)).Run()
}
`}, 0, gosec.NewConfig()},
}
