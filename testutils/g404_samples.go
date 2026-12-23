package testutils

import "github.com/securego/gosec/v2"

// SampleCodeG404 - weak random number
var SampleCodeG404 = []CodeSample{
	{[]string{`
package main

import "crypto/rand"

func main() {
	good, _ := rand.Read(nil)
	println(good)
}
`}, 0, gosec.NewConfig()},
	{[]string{`
package main

import "math/rand"

func main() {
nums := []int{1, 2, 3}
rand.Shuffle(len(nums), func(i, j int) {
nums[i], nums[j] = nums[j], nums[i]
})
}
`}, 0, gosec.NewConfig()},
	{[]string{`
package main

import "math/rand"

func main() {
bad := rand.Int()
	println(bad)
}
`}, 1, gosec.NewConfig()},
	{[]string{`
package main

import "math/rand/v2"

func main() {
nums := []int{1, 2, 3}
rand.Shuffle(len(nums), func(i, j int) {
nums[i], nums[j] = nums[j], nums[i]
})
}
`}, 0, gosec.NewConfig()},
	{[]string{`
package main

import "math/rand/v2"

func main() {
bad := rand.Int()
	println(bad)
}
`}, 1, gosec.NewConfig()},
	{[]string{`
package main

import (
	"crypto/rand"
	mrand "math/rand"
)

func main() {
	good, _ := rand.Read(nil)
	println(good)
	bad := mrand.Int31()
	println(bad)
}
`}, 1, gosec.NewConfig()},
	{[]string{`
package main

import (
	"crypto/rand"
	mrand "math/rand/v2"
)

func main() {
	good, _ := rand.Read(nil)
	println(good)
	bad := mrand.Int32()
	println(bad)
}
`}, 1, gosec.NewConfig()},
	{[]string{`
package main

import (
	"math/rand"
)

func main() {
	gen := rand.New(rand.NewSource(10))
	bad := gen.Int()
	println(bad)
}
`}, 1, gosec.NewConfig()},
	{[]string{`
package main

import (
	"math/rand/v2"
)

func main() {
	gen := rand.New(rand.NewPCG(1, 2))
	bad := gen.Int()
	println(bad)
}
`}, 1, gosec.NewConfig()},
	{[]string{`
package main

import (
	"math/rand"
)

func main() {
	bad := rand.Intn(10)
	println(bad)
}
`}, 1, gosec.NewConfig()},
	{[]string{`
package main

import (
	"math/rand/v2"
)

func main() {
	bad := rand.IntN(10)
	println(bad)
}
`}, 1, gosec.NewConfig()},
	{[]string{`
package main

import (
	"crypto/rand"
	"math/big"
	rnd "math/rand"
)

func main() {
	good, _ := rand.Int(rand.Reader, big.NewInt(int64(2)))
	println(good)
	bad := rnd.Intn(2)
	println(bad)
}
`}, 1, gosec.NewConfig()},
	{[]string{`
package main

import (
	"crypto/rand"
	"math/big"
	rnd "math/rand/v2"
)

func main() {
	good, _ := rand.Int(rand.Reader, big.NewInt(int64(2)))
	println(good)
	bad := rnd.IntN(2)
	println(bad)
}
`}, 1, gosec.NewConfig()},
	{[]string{`
package main

import (
	crand "crypto/rand"
	"math/big"
	"math/rand"
	rand2 "math/rand"
	rand3 "math/rand"
)

func main() {
	_, _ = crand.Int(crand.Reader, big.NewInt(int64(2))) // good

	_ = rand.Intn(2) // bad
	_ = rand2.Intn(2)  // bad
	_ = rand3.Intn(2)  // bad
}
`}, 3, gosec.NewConfig()},
	{[]string{`
package main

import (
	crand "crypto/rand"
	"math/big"
	"math/rand/v2"
	rand2 "math/rand/v2"
	rand3 "math/rand/v2"
)

func main() {
	_, _ = crand.Int(crand.Reader, big.NewInt(int64(2))) // good

	_ = rand.IntN(2) // bad
	_ = rand2.IntN(2)  // bad
	_ = rand3.IntN(2)  // bad
}
`}, 3, gosec.NewConfig()},
	{[]string{`
package main

import "math/rand"

func main() {
	p := rand.Perm(10) // bad
	println(len(p))
	f := rand.ExpFloat64() // bad
	println(f)
	nums := []int{1, 2, 3}
	rand.Shuffle(len(nums), func(i, j int) { // not security-sensitive
		nums[i], nums[j] = nums[j], nums[i]
	})
	println(nums[0])
}
`}, 2, gosec.NewConfig()},
	{[]string{`
package main

import "math/rand/v2"

func main() {
	u := rand.Uint() // bad
	println(u)
	p := rand.Perm(10) // bad
	println(len(p))
	f := rand.ExpFloat64() // bad
	println(f)
	nums := []int{1, 2, 3}
	rand.Shuffle(len(nums), func(i, j int) { // not security-sensitive
		nums[i], nums[j] = nums[j], nums[i]
	})
	println(nums[0])
}
`}, 3, gosec.NewConfig()},
	{[]string{`
// math/rand functions are still reported when the package is dot-imported
package main

import . "math/rand"

func main() {
	println(Intn(10)) // bad
}
`}, 1, gosec.NewConfig()},
	{[]string{`
// a function of the analyzed package is not math/rand.Intn, even when the
// package is itself named rand
package rand

import (
	crand "crypto/rand"
	"math/big"
	"math/rand"
)

// Intn returns a value in [0, n) read from the system random source.
func Intn(n int) int {
	v, err := crand.Int(crand.Reader, big.NewInt(int64(n)))
	if err != nil {
		panic(err)
	}
	return int(v.Int64())
}

func Pick(items []string) string {
	rand.Shuffle(len(items), func(i, j int) { // not security-sensitive
		items[i], items[j] = items[j], items[i]
	})
	return items[Intn(len(items))]
}
`}, 0, gosec.NewConfig()},
}
