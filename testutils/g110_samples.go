package testutils

import "github.com/securego/gosec/v2"

// SampleCodeG110 - potential DoS vulnerability via decompression bomb
var SampleCodeG110 = []CodeSample{
	{[]string{`
package main

import (
	"bytes"
	"compress/zlib"
	"io"
	"os"
)

func main() {
	buff := []byte{120, 156, 202, 72, 205, 201, 201, 215, 81, 40, 207,
		47, 202, 73, 225, 2, 4, 0, 0, 255, 255, 33, 231, 4, 147}
	b := bytes.NewReader(buff)

	r, err := zlib.NewReader(b)
	if err != nil {
		panic(err)
	}
	_, err = io.Copy(os.Stdout, r)
	if err != nil {
		panic(err)
	}

	r.Close()
}`}, 1, gosec.NewConfig()},
	{[]string{`
package main

import (
	"bytes"
	"compress/zlib"
	"io"
	"os"
)

func main() {
	buff := []byte{120, 156, 202, 72, 205, 201, 201, 215, 81, 40, 207,
		47, 202, 73, 225, 2, 4, 0, 0, 255, 255, 33, 231, 4, 147}
	b := bytes.NewReader(buff)

	r, err := zlib.NewReader(b)
	if err != nil {
		panic(err)
	}
	buf := make([]byte, 8)
	_, err = io.CopyBuffer(os.Stdout, r, buf)
	if err != nil {
		panic(err)
	}
	r.Close()
}
`}, 1, gosec.NewConfig()},
	{[]string{`
package main

import (
	"archive/zip"
	"io"
	"os"
	"strconv"
)

func main() {
	r, err := zip.OpenReader("tmp.zip")
	if err != nil {
		panic(err)
	}
	defer r.Close()

	for i, f := range r.File {
		out, err := os.OpenFile("output" + strconv.Itoa(i), os.O_WRONLY|os.O_CREATE|os.O_TRUNC, f.Mode())
		if err != nil {
			panic(err)
		}

		rc, err := f.Open()
		if err != nil {
			panic(err)
		}

		_, err = io.Copy(out, rc)

		out.Close()
		rc.Close()

		if err != nil {
			panic(err)
		}
	}
}
`}, 1, gosec.NewConfig()},
	{[]string{`
package main

import (
	"io"
	"os"
)

func main() {
	s, err := os.Open("src")
	if err != nil {
		panic(err)
	}
	defer s.Close()

	d, err := os.Create("dst")
	if err != nil {
		panic(err)
	}
	defer d.Close()

	_, err = io.Copy(d, s)
	if  err != nil {
		panic(err)
	}
}
`}, 0, gosec.NewConfig()},
	{[]string{`
package main

import (
	"compress/gzip"
	"fmt"
	"io"
	"os"
)

func main() {
	f, err := os.Open("data.gz")
	if err != nil {
		panic(err)
	}
	defer f.Close()

	r, err := gzip.NewReader(f)
	if err != nil {
		panic(err)
	}
	defer r.Close()

	data, err := io.ReadAll(r)
	if err != nil {
		panic(err)
	}
	fmt.Println(len(data))
}
`}, 1, gosec.NewConfig()},
	{[]string{`
package main

import (
	"archive/zip"
	"fmt"
	"io/ioutil"
)

func main() {
	r, err := zip.OpenReader("tmp.zip")
	if err != nil {
		panic(err)
	}
	defer r.Close()

	for _, f := range r.File {
		rc, err := f.Open()
		if err != nil {
			panic(err)
		}
		data, err := ioutil.ReadAll(rc)
		rc.Close()
		if err != nil {
			panic(err)
		}
		fmt.Println(len(data))
	}
}
`}, 1, gosec.NewConfig()},
	{[]string{`
package main

import (
	"compress/gzip"
	"fmt"
	"io"
	"os"
)

func main() {
	f, err := os.Open("data.gz")
	if err != nil {
		panic(err)
	}
	defer f.Close()

	r, err := gzip.NewReader(f)
	if err != nil {
		panic(err)
	}
	defer r.Close()

	data, err := io.ReadAll(io.LimitReader(r, 1<<20))
	if err != nil {
		panic(err)
	}
	fmt.Println(len(data))
}
`}, 0, gosec.NewConfig()},
	{[]string{`
package main

import (
	"fmt"
	"io"
	"os"
)

func main() {
	f, err := os.Open("data.txt")
	if err != nil {
		panic(err)
	}
	defer f.Close()

	data, err := io.ReadAll(f)
	if err != nil {
		panic(err)
	}
	fmt.Println(len(data))
}
`}, 0, gosec.NewConfig()},
	{[]string{`
package main

import (
	"compress/gzip"
	"fmt"
	"io"
	"os"
)

func main() {
	f, err := os.Open("data.gz")
	if err != nil {
		panic(err)
	}
	defer f.Close()

	var r, gzErr = gzip.NewReader(f)
	if gzErr != nil {
		panic(gzErr)
	}
	defer r.Close()

	data, err := io.ReadAll(r)
	if err != nil {
		panic(err)
	}
	fmt.Println(len(data))
}
`}, 1, gosec.NewConfig()},
	{[]string{`
package main

import (
	"bytes"
	"compress/flate"
	"io"
	"os"
)

func main() {
	var buf bytes.Buffer
	var r = flate.NewReader(&buf)
	defer r.Close()

	_, err := io.Copy(os.Stdout, r)
	if err != nil {
		panic(err)
	}
}
`}, 1, gosec.NewConfig()},
	{[]string{`
package main

import (
	"compress/gzip"
	"fmt"
	"io"
	"os"
)

func main() {
	f, err := os.Open("data.gz")
	if err != nil {
		panic(err)
	}
	defer f.Close()

	var r, gzErr = gzip.NewReader(f)
	if gzErr != nil {
		panic(gzErr)
	}
	defer r.Close()

	data, err := io.ReadAll(io.LimitReader(r, 1<<20))
	if err != nil {
		panic(err)
	}
	fmt.Println(len(data))
}
`}, 0, gosec.NewConfig()},
	{[]string{`
package main

import (
	"bytes"
	"compress/flate"
	"fmt"
	"io"
)

func main() {
	var buf bytes.Buffer
	data, err := io.ReadAll(flate.NewReader(&buf))
	if err != nil {
		panic(err)
	}
	fmt.Println(len(data))
}
`}, 1, gosec.NewConfig()},
	{[]string{`
package main

import (
	"compress/bzip2"
	"io"
	"os"
)

func main() {
	_, err := io.Copy(os.Stdout, bzip2.NewReader(os.Stdin))
	if err != nil {
		panic(err)
	}
}
`}, 1, gosec.NewConfig()},
	{[]string{`
package main

import (
	"bytes"
	"compress/flate"
	"fmt"
	"io"
)

func main() {
	var buf bytes.Buffer
	data, err := io.ReadAll(io.LimitReader(flate.NewReader(&buf), 1<<20))
	if err != nil {
		panic(err)
	}
	fmt.Println(len(data))
}
`}, 0, gosec.NewConfig()},
	{[]string{`
// Decompression readers wrapped in readers that do not limit the size
package main

import (
	"bufio"
	"compress/gzip"
	"crypto/sha256"
	"io"
	"os"
)

func main() {
	gz, err := gzip.NewReader(os.Stdin)
	if err != nil {
		panic(err)
	}
	_, _ = io.ReadAll(bufio.NewReader(gz))
	_, _ = io.Copy(os.Stdout, io.TeeReader(gz, sha256.New()))
	br := bufio.NewReaderSize(gz, 1<<16)
	_, _ = io.Copy(os.Stdout, br)
	_, _ = io.Copy(os.Stdout, (gz))
}
`}, 4, gosec.NewConfig()},
	{[]string{`
// Files opened by name from a zip archive
package main

import (
	"archive/zip"
	"io"
	"os"
)

func dump(r *zip.Reader) {
	f, err := r.Open("a.txt")
	if err != nil {
		panic(err)
	}
	_, _ = io.Copy(os.Stdout, f)
}

func main() {
	rc, err := zip.OpenReader("a.zip")
	if err != nil {
		panic(err)
	}
	f, err := rc.Open("b.txt")
	if err != nil {
		panic(err)
	}
	_, _ = io.ReadAll(f)
	dump(&rc.Reader)
}
`}, 2, gosec.NewConfig()},
	{[]string{`
// Buffered readers with a limited or uncompressed source (no issue)
package main

import (
	"bufio"
	"compress/gzip"
	"io"
	"os"
)

func main() {
	gz, err := gzip.NewReader(bufio.NewReader(os.Stdin))
	if err != nil {
		panic(err)
	}
	_, _ = io.ReadAll(bufio.NewReader(io.LimitReader(gz, 1<<20)))
	br := bufio.NewReader(os.Stdin)
	_, _ = io.Copy(os.Stdout, br)
}
`}, 0, gosec.NewConfig()},
	{[]string{`
// Decompression reader passed to bytes.Buffer.ReadFrom
package main

import (
	"bytes"
	"compress/gzip"
	"os"
)

func main() {
	gz, err := gzip.NewReader(os.Stdin)
	if err != nil {
		panic(err)
	}
	var buf bytes.Buffer
	_, _ = buf.ReadFrom(gz)
}
`}, 1, gosec.NewConfig()},
	{[]string{`
// Decompression reader passed to bufio.Writer.ReadFrom
package main

import (
	"bufio"
	"compress/gzip"
	"os"
)

func main() {
	gz, err := gzip.NewReader(os.Stdin)
	if err != nil {
		panic(err)
	}
	w := bufio.NewWriter(os.Stdout)
	_, _ = w.ReadFrom(gz)
	_ = w.Flush()
}
`}, 1, gosec.NewConfig()},
	{[]string{`
// Decompression reader passed to os.File.ReadFrom
package main

import (
	"compress/gzip"
	"os"
)

func main() {
	gz, err := gzip.NewReader(os.Stdin)
	if err != nil {
		panic(err)
	}
	out, err := os.Create("out")
	if err != nil {
		panic(err)
	}
	_, _ = out.ReadFrom(gz)
}
`}, 1, gosec.NewConfig()},
	{[]string{`
// Decompression reader behind io.MultiReader in the call
package main

import (
	"compress/gzip"
	"io"
	"os"
	"strings"
)

func main() {
	gz, err := gzip.NewReader(os.Stdin)
	if err != nil {
		panic(err)
	}
	_, _ = io.Copy(os.Stdout, io.MultiReader(strings.NewReader("x"), gz))
}
`}, 1, gosec.NewConfig()},
	{[]string{`
// io.MultiReader of a decompression reader held in a variable
package main

import (
	"compress/gzip"
	"io"
	"os"
	"strings"
)

func main() {
	gz, err := gzip.NewReader(os.Stdin)
	if err != nil {
		panic(err)
	}
	mr := io.MultiReader(gz, strings.NewReader("x"))
	_, _ = io.ReadAll(mr)
}
`}, 1, gosec.NewConfig()},
	{[]string{`
// Alias of a decompression reader passed to ReadFrom
package main

import (
	"bytes"
	"compress/gzip"
	"os"
)

func main() {
	gz, err := gzip.NewReader(os.Stdin)
	if err != nil {
		panic(err)
	}
	alias := gz
	var buf bytes.Buffer
	_, _ = buf.ReadFrom(alias)
}
`}, 1, gosec.NewConfig()},
	{[]string{`
// Decompression reader nested in io.MultiReader and bufio.Reader
package main

import (
	"bufio"
	"compress/gzip"
	"io"
	"os"
	"strings"
)

func main() {
	gz, err := gzip.NewReader(os.Stdin)
	if err != nil {
		panic(err)
	}
	_, _ = io.ReadAll(bufio.NewReader(io.MultiReader(strings.NewReader("x"), gz)))
}
`}, 1, gosec.NewConfig()},
	{[]string{`
// Limited decompression readers passed to ReadFrom and io.MultiReader (no issue)
package main

import (
	"bytes"
	"compress/gzip"
	"io"
	"os"
	"strings"
)

func main() {
	gz, err := gzip.NewReader(os.Stdin)
	if err != nil {
		panic(err)
	}
	var buf bytes.Buffer
	_, _ = buf.ReadFrom(io.LimitReader(gz, 1<<20))
	_, _ = io.Copy(os.Stdout, io.MultiReader(io.LimitReader(gz, 1<<20), strings.NewReader("x")))
	limited := io.LimitReader(gz, 1<<20)
	_, _ = io.ReadAll(limited)
}
`}, 0, gosec.NewConfig()},
	{[]string{`
// Uncompressed readers passed to ReadFrom and io.MultiReader (no issue)
package main

import (
	"bytes"
	"io"
	"os"
	"strings"
)

func main() {
	var buf bytes.Buffer
	_, _ = buf.ReadFrom(strings.NewReader("x"))
	_, _ = io.Copy(os.Stdout, io.MultiReader(strings.NewReader("x"), strings.NewReader("y")))
	in, err := os.Open("in")
	if err != nil {
		panic(err)
	}
	_, _ = buf.ReadFrom(in)
}
`}, 0, gosec.NewConfig()},
}
