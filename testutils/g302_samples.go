package testutils

import "github.com/securego/gosec/v2"

// SampleCodeG302 - file create / chmod permissions check
var SampleCodeG302 = []CodeSample{
	{[]string{`
package main

import (
	"fmt"
	"os"
)

func main() {
	err := os.Chmod("/tmp/somefile", 0777)
	if err != nil {
		fmt.Println("Error when changing file permissions!")
		return
	}
}
`}, 1, gosec.NewConfig()},
	{[]string{`
package main

import (
	"fmt"
	"os"
)

func main() {
	_, err := os.OpenFile("/tmp/thing", os.O_CREATE|os.O_WRONLY, 0666)
	if err != nil {
		fmt.Println("Error opening a file!")
		return
	}
}
`}, 1, gosec.NewConfig()},
	{[]string{`
package main

import (
	"fmt"
	"os"
)

func main() {
	err := os.Chmod("/tmp/mydir", 0400)
	if err != nil {
		fmt.Println("Error")
		return
	}
}
`}, 0, gosec.NewConfig()},
	{[]string{`
package main

import (
	"fmt"
	"os"
)

func main() {
	_, err := os.OpenFile("/tmp/thing", os.O_CREATE|os.O_WRONLY, 0600)
	if err != nil {
		fmt.Println("Error opening a file!")
		return
	}
}
`}, 0, gosec.NewConfig()},
	{[]string{`
package main

import "os"

const weakChmodPerm = 0777

func main() {
	_ = os.Chmod("/tmp/somefile", weakChmodPerm)
}
`}, 1, gosec.NewConfig()},
	{[]string{`
package main

import "os"

func main() {
	_, _ = os.OpenFile("/tmp/thing", os.O_CREATE|os.O_WRONLY, 0600|0066)
}
`}, 1, gosec.NewConfig()},
	{[]string{`
package main

import "os"

const safeFilePerm = 0600

func main() {
	_ = os.Chmod("/tmp/somefile", safeFilePerm)
	_, _ = os.OpenFile("/tmp/thing", os.O_CREATE|os.O_WRONLY, os.FileMode(safeFilePerm))
}
`}, 0, gosec.NewConfig()},
	{[]string{`
package main

import "os"

func main() {
	f, err := os.Create("/tmp/somefile")
	if err != nil {
		return
	}
	defer f.Close()
	_ = f.Chmod(0777)
}
`}, 1, gosec.NewConfig()},
	{[]string{`
package main

import "os"

type logFile struct {
	*os.File
}

func main() {
	f, err := os.OpenFile("/tmp/somefile", os.O_CREATE|os.O_WRONLY, 0600)
	if err != nil {
		return
	}
	lf := logFile{f}
	_ = lf.Chmod(os.ModePerm)
}
`}, 1, gosec.NewConfig()},
	{[]string{`
package main

import "os"

func main() {
	f, err := os.Create("/tmp/somefile")
	if err != nil {
		return
	}
	defer f.Close()
	_ = f.Chmod(0600)
}
`}, 0, gosec.NewConfig()},
	{[]string{`
package main

type file struct{}

func (file) Chmod(mode uint32) error { return nil }

func main() {
	var f file
	_ = f.Chmod(0777)
}
`}, 0, gosec.NewConfig()},
	{[]string{`
package main

import "os"

func main() {
	root, err := os.OpenRoot("/tmp")
	if err != nil {
		return
	}
	defer root.Close()
	f, err := root.OpenFile("thing", os.O_CREATE|os.O_WRONLY, 0666)
	if err != nil {
		return
	}
	defer f.Close()
	_ = root.Chmod("somefile", 0777)
}
`}, 2, gosec.NewConfig()},
	{[]string{`
package main

import "os"

func main() {
	root, err := os.OpenRoot("/tmp")
	if err != nil {
		return
	}
	defer root.Close()
	f, err := root.OpenFile("thing", os.O_CREATE|os.O_WRONLY, 0600)
	if err != nil {
		return
	}
	defer f.Close()
	_ = root.Chmod("somefile", 0400)
}
`}, 0, gosec.NewConfig()},
	{[]string{`
package main

import (
	"fmt"
	"os"
)

func main() {
	mode := os.FileMode(0777)
	f, err := os.OpenFile("/tmp/thing", os.O_CREATE|os.O_WRONLY, mode)
	if err != nil {
		fmt.Println(err)
		return
	}
	defer f.Close()
	var chmodMode os.FileMode = 0o666
	if err := os.Chmod("/tmp/thing", chmodMode); err != nil {
		fmt.Println(err)
	}
}
`}, 2, gosec.NewConfig()},
	{[]string{`
package main

import (
	"fmt"
	"os"
)

func setMode(private bool) {
	mode := os.FileMode(0600)
	f, err := os.OpenFile("/tmp/thing", os.O_CREATE|os.O_WRONLY, mode)
	if err != nil {
		fmt.Println(err)
		return
	}
	defer f.Close()
	chmodMode := os.FileMode(0777)
	if private {
		chmodMode = 0600
	}
	if err := os.Chmod("/tmp/thing", chmodMode); err != nil {
		fmt.Println(err)
	}
}

func main() {
	setMode(true)
}
`}, 0, gosec.NewConfig()},
	{[]string{`
package main

import (
	"fmt"
	"os"
)

func main() {
	if err := os.Chmod("/tmp/thing.sock", 0o600|os.ModeSticky); err != nil {
		fmt.Println(err)
	}
}
`}, 0, gosec.NewConfig()},
	{[]string{`
package main

import (
	"fmt"
	"os"
)

func main() {
	if err := os.Chmod("/tmp/thing.sock", 0o660|os.ModeSticky); err != nil {
		fmt.Println(err)
	}
}
`}, 1, gosec.NewConfig()},
	{[]string{`
package main

import (
	"fmt"
	"os"
)

func main() {
	if err := os.Chmod("/tmp/thing", 0o600|os.ModeSetuid); err != nil {
		fmt.Println(err)
	}
}
`}, 1, gosec.NewConfig()},
	{[]string{`
package main

import (
	"fmt"
	"os"
)

func main() {
	if err := os.Chmod("/tmp/thing", 0o600|os.ModeSetgid); err != nil {
		fmt.Println(err)
	}
}
`}, 1, gosec.NewConfig()},
	{[]string{`
package main

import (
	"fmt"
	"os"
)

func main() {
	// The mode is only used when the file is created, so it is irrelevant
	// when the flag does not include O_CREATE.
	f, err := os.OpenFile("/var/log/app.log", os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		fmt.Println(err)
		return
	}
	defer f.Close()
	g, err := os.OpenFile("/var/log/app.log", os.O_RDONLY, 0o666)
	if err != nil {
		fmt.Println(err)
		return
	}
	defer g.Close()
}
`}, 0, gosec.NewConfig()},
	{[]string{`
package main

import (
	"fmt"
	"os"
)

func main() {
	f, err := os.OpenFile("/var/log/app.log", os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o644)
	if err != nil {
		fmt.Println(err)
		return
	}
	defer f.Close()
}
`}, 1, gosec.NewConfig()},
	{[]string{`
package main

import (
	"fmt"
	"os"
)

func openFlags() int { return os.O_WRONLY }

func main() {
	// The flag cannot be resolved, so the file may be created.
	f, err := os.OpenFile("/var/log/app.log", openFlags(), 0o644)
	if err != nil {
		fmt.Println(err)
		return
	}
	defer f.Close()
}
`}, 1, gosec.NewConfig()},
}
