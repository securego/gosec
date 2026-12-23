package testutils

import "github.com/securego/gosec/v2"

// SampleCodeG204 - Subprocess auditing
var SampleCodeG204 = []CodeSample{
	{[]string{`
package main

import "os"

func run(cmd string) {
	proc, err := os.StartProcess(cmd, []string{cmd, "-la"}, &os.ProcAttr{})
	_ = proc
	_ = err
}
`}, 1, gosec.NewConfig()},
	{[]string{`
package main

import "os"

func run(argv []string) {
	proc, err := os.StartProcess("/bin/ls", argv, &os.ProcAttr{})
	_ = proc
	_ = err
}
`}, 1, gosec.NewConfig()},
	{[]string{`
package main

import "os"

func main() {
	proc, err := os.StartProcess("/bin/ls", []string{"/bin/ls", "-la"}, &os.ProcAttr{Dir: "/tmp", Env: []string{"PATH=/bin"}})
	_ = proc
	_ = err
}
`}, 0, gosec.NewConfig()},
	{[]string{`
package main

import (
	"log"
	"os/exec"
	"context"
)

func main() {
	err := exec.CommandContext(context.Background(), "git", "rev-parse", "--show-toplevel").Run()
 	if err != nil {
		log.Fatal(err)
	}
  	log.Printf("Command finished with error: %v", err)
}
`}, 0, gosec.NewConfig()},
	{[]string{`
// Calling any function which starts a new process with using
// command line arguments as it's arguments is considered dangerous
package main

import (
	"context"
	"log"
	"os"
	"os/exec"
)

func main() {
	err := exec.CommandContext(context.Background(), os.Args[0], "5").Run()
	if err != nil {
		log.Fatal(err)
	}
	log.Printf("Command finished with error: %v", err)
}
`}, 1, gosec.NewConfig()},
	{[]string{`
// Initializing a local variable using a environmental
// variable is consider as a dangerous user input
package main

import (
	"log"
	"os"
	"os/exec"
)

func main() {
	run := "sleep" + os.Getenv("SOMETHING")
	cmd := exec.Command(run, "5")
	err := cmd.Start()
	if err != nil {
		log.Fatal(err)
	}
	log.Printf("Waiting for command to finish...")
	err = cmd.Wait()
	log.Printf("Command finished with error: %v", err)
}
`}, 1, gosec.NewConfig()},
	{[]string{`
// gosec doesn't have enough context to decide that the
// command argument of the RunCmd function is hardcoded string
// and that's why it's better to warn the user so he can audit it
package main

import (
	"log"
	"os/exec"
)

func RunCmd(command string) {
	cmd := exec.Command(command, "5")
	err := cmd.Start()
	if err != nil {
		log.Fatal(err)
	}
	log.Printf("Waiting for command to finish...")
	err = cmd.Wait()
}

func main() {
	RunCmd("sleep")
}
`}, 0, gosec.NewConfig()},
	{[]string{`
package main

import (
	"log"
	"os/exec"
)

func RunCmd(a string, c string) {
	cmd := exec.Command(c)
	err := cmd.Start()
	if err != nil {
		log.Fatal(err)
	}
	log.Printf("Waiting for command to finish...")
	err = cmd.Wait()

	cmd = exec.Command(a)
	err = cmd.Start()
	if err != nil {
		log.Fatal(err)
	}
	log.Printf("Waiting for command to finish...")
	err = cmd.Wait()
}

func main() {
	RunCmd("ll", "ls")
}
`}, 0, gosec.NewConfig()},
	{[]string{`
// syscall.Exec function called with hardcoded arguments
// shouldn't be consider as a command injection
package main

import (
	"fmt"
	"syscall"
)

func main() {
	err := syscall.Exec("/bin/cat", []string{"/etc/passwd"}, nil)
	if err != nil {
		fmt.Printf("Error: %v\n", err)
	}
}
`}, 0, gosec.NewConfig()},
	{
		[]string{`
package main

import (
	"fmt"
	"syscall"
)

func RunCmd(command string) {
	_, err := syscall.ForkExec(command, []string{}, nil)
	if err != nil {
	    fmt.Printf("Error: %v\n", err)
	}
}

func main() {
	RunCmd("sleep")
}
`}, 1, gosec.NewConfig(),
	},
	{[]string{`
package main

import (
	"fmt"
	"syscall"
)

func RunCmd(command string) {
	_, _, err := syscall.StartProcess(command, []string{}, nil)
	if err != nil {
	    fmt.Printf("Error: %v\n", err)
	}
}

func main() {
	RunCmd("sleep")
}
`}, 1, gosec.NewConfig()},
	{[]string{`
// starting a process with a variable as an argument
// even if not constant is not considered as dangerous
// because it has hardcoded value
package main

import (
	"log"
	"os/exec"
)

func main() {
	run := "sleep"
	cmd := exec.Command(run, "5")
	err := cmd.Start()
	if err != nil {
		log.Fatal(err)
	}
	log.Printf("Waiting for command to finish...")
	err = cmd.Wait()
	log.Printf("Command finished with error: %v", err)
}
`}, 0, gosec.NewConfig()},
	{[]string{`
// exec.Command from supplemental package sys/execabs
// using variable arguments
package main

import (
	"context"
	"log"
	"os"
	exec "golang.org/x/sys/execabs"
)

func main() {
	err := exec.CommandContext(context.Background(), os.Args[0], "5").Run()
	if err != nil {
		log.Fatal(err)
	}
	log.Printf("Command finished with error: %v", err)
}
`}, 1, gosec.NewConfig()},
	{[]string{`
// Initializing a local variable using a environmental
// variable is consider as a dangerous user input
package main

import (
	"log"
	"os"
	"os/exec"
)

func main() {
	var run = "sleep" + os.Getenv("SOMETHING")
	cmd := exec.Command(run, "5")
	err := cmd.Start()
	if err != nil {
		log.Fatal(err)
	}
	log.Printf("Waiting for command to finish...")
	err = cmd.Wait()
	log.Printf("Command finished with error: %v", err)
}
`}, 1, gosec.NewConfig()},
	{[]string{`
package main

import (
	"os/exec"
	"runtime"
)

// Safe OS-specific command selection using a hard-coded map and slice operations.
// Closely matches the pattern in https://github.com/securego/gosec/issues/1199.
// The command name and fixed arguments are fully resolved from constant composite literals,
// even though the map key is runtime.GOOS (non-constant in analysis).
func main() {
	commands := map[string][]string{
		"darwin":  {"open"},
		"freebsd": {"xdg-open"},
		"linux":   {"xdg-open"},
		"netbsd":  {"xdg-open"},
		"openbsd": {"xdg-open"},
		"windows": {"cmd", "/c", "start"},
	}

	platform := runtime.GOOS

	cmdArgs := commands[platform]
	if cmdArgs == nil {
		return // unsupported platform
	}

	exe := cmdArgs[0]
	args := cmdArgs[1:]

	// No dynamic/tainted input; fixed args passed via ... expansion
	_ = exec.Command(exe, args...)
}
`}, 0, gosec.NewConfig()},
	{[]string{`
package main

import (
	"os/exec"
)

// Direct use of a function parameter in exec.Command.
// This is clearly tainted input (parameter from caller, potentially user-controlled).
func vulnerable(command string) {
	// Dangerous pattern: passing unsanitized input to a shell
	_ = exec.Command("bash", "-c", command)
}

func main() {
	// In real scenarios, this could be user input (e.g., via flag, HTTP param, etc.)
	vulnerable("echo safe")
}
`}, 1, gosec.NewConfig()},
	{[]string{`
package main

import (
	"os/exec"
)

// Indirect use: assign parameter to local variable before use.
// Included for comparison/regression testing.
func vulnerable(command string) {
	cmdStr := command // local assignment
	_ = exec.Command("bash", "-c", cmdStr)
}

func main() {
	vulnerable("echo safe")
}
`}, 1, gosec.NewConfig()},
	{[]string{`
// constants from another package are known at compile time
package main

import (
	"os"
	"os/exec"
	"runtime"
)

func main() {
	_ = exec.Command("go", "build", "-o", os.DevNull, ".").Run()
	_ = exec.Command("go", "env", "GOOS="+runtime.GOOS).Run()
}
`}, 0, gosec.NewConfig()},
	{[]string{`
// variables from another package are still reported
package main

import (
	"os"
	"os/exec"
)

func main() {
	_ = exec.Command("go", "build", "-o", os.Args[1], ".").Run()
}
`}, 1, gosec.NewConfig()},
	{[]string{`
// the context is not the command when CommandContext comes from sys/execabs
package main

import (
	"context"

	"golang.org/x/sys/execabs"
)

func main() {
	_ = execabs.CommandContext(context.Background(), "git", "status").Run()
}
`}, 0, gosec.NewConfig()},
	{[]string{`
// the context is not the command when os/exec is imported under another name
package main

import (
	"context"
	"time"

	osexec "os/exec"
)

func main() {
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	_ = osexec.CommandContext(ctx, "git", "status").Run()
}
`}, 0, gosec.NewConfig()},
	{[]string{`
// a variable command is still reported through sys/execabs
package main

import (
	"context"
	"os"

	"golang.org/x/sys/execabs"
)

func main() {
	_ = execabs.CommandContext(context.Background(), os.Args[1]).Run()
}
`}, 1, gosec.NewConfig()},
	{[]string{`
// variable arguments are still reported when os/exec is imported under another name
package main

import (
	"context"
	"os"

	osexec "os/exec"
)

func main() {
	_ = osexec.CommandContext(context.Background(), "sh", "-c", os.Getenv("CMD")).Run()
}
`}, 1, gosec.NewConfig()},
	{[]string{`
// variable arguments are still reported when os/exec is dot-imported
package main

import (
	"os"
	. "os/exec"
)

func main() {
	_ = Command(os.Args[1]).Run()
}
`}, 1, gosec.NewConfig()},
	{[]string{`
// constant arguments stay clean when os/exec is dot-imported
package main

import (
	. "os/exec"
)

func main() {
	_ = Command("ls", "-l").Run()
}
`}, 0, gosec.NewConfig()},
	{[]string{`
// a function of the analyzed package is not os/exec.Command, even when the
// package is itself named exec
package exec

import (
	"os"
	"os/exec"
)

// Command describes a command without running it.
func Command(name string) string {
	return "echo " + name
}

func Describe() string {
	name := os.Getenv("NAME")
	return Command(name)
}

func Path() (string, error) {
	return exec.LookPath("ls")
}
`}, 0, gosec.NewConfig()},
}
