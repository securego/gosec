package testutils

import "github.com/securego/gosec/v2"

// SampleCodeG102 code snippets for network binding
var SampleCodeG102 = []CodeSample{
	// Bind to all networks explicitly
	{[]string{`
package main

import (
	"log"
	"net"
)

func main() {
	l, err := net.Listen("tcp", "0.0.0.0:2000")
	if err != nil {
		log.Fatal(err)
	}
	defer l.Close()
}
`}, 1, gosec.NewConfig()},
	// Bind to all networks implicitly (default if host omitted)
	{[]string{`
package main

import (
	"log"
	"net"
)

func main() {
		l, err := net.Listen("tcp", ":2000")
	if err != nil {
		log.Fatal(err)
	}
	defer l.Close()
}
`}, 1, gosec.NewConfig()},
	// Bind to all networks indirectly through a parsing function
	{[]string{`
package main

import (
	"log"
	"net"
)

func parseListenAddr(listenAddr string) (network string, addr string) {
	return "", ""
}

func main() {
	addr := ":2000"
	l, err := net.Listen(parseListenAddr(addr))
	if err != nil {
		log.Fatal(err)
	}
	defer l.Close()
}
`}, 1, gosec.NewConfig()},
	// Bind to all networks indirectly through a parsing function
	{[]string{`
package main

import (
	"log"
	"net"
)

const addr = ":2000"

func parseListenAddr(listenAddr string) (network string, addr string) {
	return "", ""
}

func main() {
	l, err := net.Listen(parseListenAddr(addr))
	if err != nil {
		log.Fatal(err)
	}
	defer l.Close()
}
`}, 1, gosec.NewConfig()},
	{[]string{`
package main

import (
	"log"
	"net"
)

const addr = "0.0.0.0:2000"

func main() {
	l, err := net.Listen("tcp", addr)
	if err != nil {
		log.Fatal(err)
	}
	defer l.Close()
}
`}, 1, gosec.NewConfig()},
	// Bind to all networks through the IPv6 unspecified address
	{[]string{`
package main

import (
	"log"
	"net"
)

func main() {
	l, err := net.Listen("tcp", "[::]:2000")
	if err != nil {
		log.Fatal(err)
	}
	defer l.Close()
}
`}, 1, gosec.NewConfig()},
	{[]string{`
package main

import (
	"crypto/tls"
	"log"
)

const addr = "[::]:2000"

func main() {
	l, err := tls.Listen("tcp", addr, &tls.Config{})
	if err != nil {
		log.Fatal(err)
	}
	defer l.Close()
}
`}, 1, gosec.NewConfig()},
	// Bind to the IPv6 loopback address only
	{[]string{`
package main

import (
	"log"
	"net"
)

func main() {
	l, err := net.Listen("tcp", "[::1]:2000")
	if err != nil {
		log.Fatal(err)
	}
	defer l.Close()
}
`}, 0, gosec.NewConfig()},
	// Bind to the IPv4 loopback address only
	{[]string{`
package main

import (
	"log"
	"net"
)

func main() {
	l, err := net.Listen("tcp", "127.0.0.1:2000")
	if err != nil {
		log.Fatal(err)
	}
	defer l.Close()
}
`}, 0, gosec.NewConfig()},
	// Bind to all networks with the port appended to an empty host
	{[]string{`
package main

import (
	"log"
	"net"
)

func listen(port string) {
	l, err := net.Listen("tcp", ":"+port)
	if err != nil {
		log.Fatal(err)
	}
	defer l.Close()
}

func main() {
	listen("2000")
}
`}, 1, gosec.NewConfig()},
	// Bind to all networks with the port appended to 0.0.0.0
	{[]string{`
package main

import (
	"crypto/tls"
	"log"
	"os"
)

func main() {
	l, err := tls.Listen("tcp", "0.0.0.0:"+os.Getenv("PORT"), &tls.Config{})
	if err != nil {
		log.Fatal(err)
	}
	defer l.Close()
}
`}, 1, gosec.NewConfig()},
	// Bind to all networks through a constant declared in another file
	{[]string{`
package main

import (
	"log"
	"net"
)

func main() {
	l, err := net.Listen("tcp", listenAddr)
	if err != nil {
		log.Fatal(err)
	}
	defer l.Close()
}
`, `
package main

const listenAddr = "[::]:2000"
`}, 1, gosec.NewConfig()},
	// Bind to the loopback address with the port appended
	{[]string{`
package main

import (
	"log"
	"net"
)

func listen(port string) {
	l, err := net.Listen("tcp", "127.0.0.1:"+port)
	if err != nil {
		log.Fatal(err)
	}
	defer l.Close()
}

func main() {
	listen("2000")
}
`}, 0, gosec.NewConfig()},
	// Bind to a host that is not known statically
	{[]string{`
package main

import (
	"log"
	"net"
)

func listen(host, port string) {
	l, err := net.Listen("tcp", host+":"+port)
	if err != nil {
		log.Fatal(err)
	}
	defer l.Close()
}

func main() {
	listen("localhost", "2000")
}
`}, 0, gosec.NewConfig()},
	// Bind a packet listener to all networks implicitly
	{[]string{`
package main

import (
	"log"
	"net"
)

func main() {
	conn, err := net.ListenPacket("udp", ":5353")
	if err != nil {
		log.Fatal(err)
	}
	defer conn.Close()
}
`}, 1, gosec.NewConfig()},
	// Bind a packet listener to all networks explicitly
	{[]string{`
package main

import (
	"log"
	"net"
)

func main() {
	conn, err := net.ListenPacket("udp", "0.0.0.0:5353")
	if err != nil {
		log.Fatal(err)
	}
	defer conn.Close()
}
`}, 1, gosec.NewConfig()},
	// Bind a packet listener to localhost
	{[]string{`
package main

import (
	"log"
	"net"
)

func main() {
	conn, err := net.ListenPacket("udp", "127.0.0.1:5353")
	if err != nil {
		log.Fatal(err)
	}
	defer conn.Close()
}
`}, 0, gosec.NewConfig()},
	// Bind to all interfaces through a net.ListenConfig
	{[]string{`
package main

import (
	"context"
	"log"
	"net"
)

func main() {
	var lc net.ListenConfig
	l, err := lc.Listen(context.Background(), "tcp", "0.0.0.0:2000")
	if err != nil {
		log.Fatal(err)
	}
	defer l.Close()
}
`}, 1, gosec.NewConfig()},
	// Bind a packet listener to all interfaces through a *net.ListenConfig
	{[]string{`
package main

import (
	"context"
	"log"
	"net"
)

func main() {
	lc := &net.ListenConfig{KeepAlive: -1}
	addr := ":5353"
	conn, err := lc.ListenPacket(context.Background(), "udp", addr)
	if err != nil {
		log.Fatal(err)
	}
	defer conn.Close()
}
`}, 1, gosec.NewConfig()},
	// Bind to localhost through a net.ListenConfig
	{[]string{`
package main

import (
	"context"
	"log"
	"net"
)

func main() {
	l, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", "127.0.0.1:2000")
	if err != nil {
		log.Fatal(err)
	}
	defer l.Close()
}
`}, 0, gosec.NewConfig()},
	// Bind to the unspecified IPv6 address in expanded and IPv4-mapped forms
	{[]string{`
package main

import "net"

func main() {
 net.Listen("tcp", "[0:0:0:0:0:0:0:0]:2000")
 net.Listen("tcp", "[::ffff:0.0.0.0]:2000")
 net.ListenPacket("udp", "[::ffff:0000:0000]:2000")
}
`}, 3, gosec.NewConfig()},

	// Bind to all interfaces with an empty address
	{[]string{`
package main

import (
 "context"
 "net"
)

func main() {
 net.Listen("tcp", "")
 net.ListenPacket("udp", "")
 lc := &net.ListenConfig{}
 lc.Listen(context.Background(), "tcp", "")
 lc.ListenPacket(context.Background(), "udp", "")
}
`}, 4, gosec.NewConfig()},

	// Bind to the unspecified IPv6 address built with string concatenation
	{[]string{`
package main

import "net"

func main() {
 port := "2000"
 net.Listen("tcp", "[0:0:0:0:0:0:0:0]:"+port)
 net.Listen("tcp", "[::ffff:0.0.0.0]:"+port)
}
`}, 2, gosec.NewConfig()},

	// Unix domain socket addresses are filesystem paths, not IP addresses
	{[]string{`
package main

import (
 "context"
 "net"
)

func main() {
 network := "unix"
 net.Listen("unix", "")
 net.Listen(network, ":2000")
 net.ListenPacket("unixgram", "0.0.0.0")
 lc := &net.ListenConfig{}
 lc.Listen(context.Background(), "unixpacket", "[::]:2000")
}
`}, 0, gosec.NewConfig()},

	// Loopback and hostname addresses do not bind to all interfaces
	{[]string{`
package main

import "net"

func main() {
 address := "127.0.0.1:2000"
 net.Listen("tcp", "[0:0:0:0:0:0:0:1]:2000")
 net.Listen("tcp", "[::ffff:127.0.0.1]:2000")
 net.Listen("tcp", "0.0.0.0.example.com:2000")
 net.Listen("tcp", ""+address)
}
`}, 0, gosec.NewConfig()},
	// Bind to the unspecified IPv6 address with a zone identifier
	{[]string{`
package main

import "net"

func main() {
	net.Listen("tcp", "[::%eth0]:2000")
}
`}, 1, gosec.NewConfig()},
	// Bind to the unspecified IPv6 address without a port
	{[]string{`
package main

import "net"

func main() {
	net.Listen("tcp", "[::]")
}
`}, 1, gosec.NewConfig()},
	// Bind to all interfaces through a parenthesized address
	{[]string{`
package main

import "net"

func main() {
	addr := ":2000"
	net.Listen("tcp", (addr))
}
`}, 1, gosec.NewConfig()},
	// A network that is not known statically is still checked, while a
	// partially known Unix network name is not
	{[]string{`
package main

import (
	"net"
	"os"
)

func main() {
	net.Listen(os.Getenv("NETWORK"), ":2000")
	net.Listen("unix"+os.Getenv("SUFFIX"), "[::]:2000")
}
`}, 1, gosec.NewConfig()},
}
