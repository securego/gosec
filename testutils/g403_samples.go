package testutils

import "github.com/securego/gosec/v2"

// SampleCodeG403 - weak key strength
var SampleCodeG403 = []CodeSample{
	{[]string{`
package main

import (
	"crypto/rand"
	"crypto/rsa"
	"fmt"
)

func main() {
	//Generate Private Key
	pvk, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		fmt.Println(err)
	}
	fmt.Println(pvk)
}
`}, 1, gosec.NewConfig()},
	{[]string{`
package main

import (
	"crypto/rand"
	"crypto/rsa"
)

const weakKeyBits = 1024

func main() {
	_, _ = rsa.GenerateKey(rand.Reader, weakKeyBits)
}
`}, 1, gosec.NewConfig()},
	{[]string{`
package main

import (
	"crypto/rand"
	"crypto/rsa"
)

func main() {
	_, _ = rsa.GenerateKey(rand.Reader, 1<<10)
}
`}, 1, gosec.NewConfig()},
	{[]string{`
package main

import (
	"crypto/rand"
	"crypto/rsa"
)

const secureKeyBits = 2048

func main() {
	_, _ = rsa.GenerateKey(rand.Reader, secureKeyBits)
}
`}, 0, gosec.NewConfig()},
	// Runtime values are unknown and must not be reported as weak constants.
	{[]string{`
package main

import (
	"crypto/rand"
	"crypto/rsa"
)

func generate(bits int) {
	_, _ = rsa.GenerateKey(rand.Reader, bits)
}
`}, 0, gosec.NewConfig()},
	{[]string{`
package main

import (
	"crypto/rand"
	"crypto/rsa"
)

func main() {
	_, _ = rsa.GenerateMultiPrimeKey(rand.Reader, 2, 1024)
}
`}, 1, gosec.NewConfig()},
	{[]string{`
package main

import (
	"crypto/rand"
	"crypto/rsa"
)

const weakKeyBits = 1536

func main() {
	_, _ = rsa.GenerateMultiPrimeKey(rand.Reader, 3, weakKeyBits)
}
`}, 1, gosec.NewConfig()},
	// The prime count is not the key size.
	{[]string{`
package main

import (
	"crypto/rand"
	"crypto/rsa"
)

func main() {
	_, _ = rsa.GenerateMultiPrimeKey(rand.Reader, 2, 4096)
}
`}, 0, gosec.NewConfig()},
	{[]string{`
package main

import (
	"crypto/rand"
	"crypto/rsa"
)

func generate(bits int) {
	_, _ = rsa.GenerateMultiPrimeKey(rand.Reader, 2, bits)
}
`}, 0, gosec.NewConfig()},
	// A local variable set once from a constant is checked like the constant.
	{[]string{`
package main

import (
	"crypto/rand"
	"crypto/rsa"
)

func main() {
	bits := 1024
	_, _ = rsa.GenerateKey(rand.Reader, bits)
}
`}, 1, gosec.NewConfig()},
	{[]string{`
package main

import (
	"crypto/rand"
	"crypto/rsa"
)

func main() {
	var bits = 1 << 10
	_, _ = rsa.GenerateMultiPrimeKey(rand.Reader, 2, bits)
}
`}, 1, gosec.NewConfig()},
	{[]string{`
package main

import (
	"crypto/rand"
	"crypto/rsa"
)

func main() {
	bits := 4096
	_, _ = rsa.GenerateKey(rand.Reader, bits)
}
`}, 0, gosec.NewConfig()},
	// The variable may hold another value by the time of the call.
	{[]string{`
package main

import (
	"crypto/rand"
	"crypto/rsa"
	"os"
)

func main() {
	bits := 1024
	if len(os.Args) > 1 {
		bits = 4096
	}
	_, _ = rsa.GenerateKey(rand.Reader, bits)
}
`}, 0, gosec.NewConfig()},
	{[]string{`
package main

import (
	"crypto/rand"
	"crypto/rsa"
	"flag"
)

func main() {
	bits := 1024
	flag.IntVar(&bits, "bits", 4096, "key size")
	flag.Parse()
	_, _ = rsa.GenerateKey(rand.Reader, bits)
}
`}, 0, gosec.NewConfig()},
	{[]string{`
package main

import (
	"crypto/rand"
	"crypto/rsa"
)

func main() {
	bits := 1024
	grow := func() { bits *= 4 }
	grow()
	_, _ = rsa.GenerateKey(rand.Reader, bits)
}
`}, 0, gosec.NewConfig()},
}
