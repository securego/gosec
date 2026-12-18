package testutils

import "github.com/securego/gosec/v2"

var (
	// SampleCodeCompilationFail provides a file that won't compile.
	SampleCodeCompilationFail = []CodeSample{
		{[]string{`
package main

func main() {
  fmt.Println("no package imported error")
}
`}, 1, gosec.NewConfig()},
		{[]string{`
package main

import "os/exec"

func main() {
	_ = exec.CommandContext()
}
`}, 1, gosec.NewConfig()},
		{[]string{`
package main

import (
	"crypto/rand"
	"crypto/rsa"
)

func main() {
	_, _ = rsa.GenerateKey(rand.Reader)
}
`}, 1, gosec.NewConfig()},
		{[]string{`
package main

import (
	"crypto/rand"
	"crypto/rsa"
)

func main() {
	_, _ = rsa.GenerateMultiPrimeKey(rand.Reader, 3)
}
`}, 1, gosec.NewConfig()},
		{[]string{`
package main

import "os"

func main() {
	_, _ = os.Create()
}
`}, 1, gosec.NewConfig()},
		{[]string{`
package main

import (
	"database/sql"
	"fmt"
)

func main() {
	db, _ := sql.Open("sqlite3", ":memory:")
	_, _ = db.Query(fmt.Fprintf())
}
`}, 1, gosec.NewConfig()},
		{[]string{`
package main

import "net/url"

func main() {
	_, _ = url.JoinPath()
}
`}, 1, gosec.NewConfig()},
		{[]string{`
package main

import (
	"database/sql"
	"fmt"
)

func main() {
	db, _ := sql.Open("sqlite3", ":memory:")
	_, _ = db.Query(fmt.Fprintf(nil))
}
`}, 1, gosec.NewConfig()},
	}

	// SampleCodeBuildTag provides a small program that should only compile
	// provided a build tag.
	SampleCodeBuildTag = []CodeSample{
		{[]string{`
// +build tag
package main

import "fmt"

func main() {
  fmt.Println("Hello world")
}
`}, 0, gosec.NewConfig()},
	}
)
