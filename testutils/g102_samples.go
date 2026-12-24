package testutils

import "github.com/securego/gosec/v2"

// SampleCodeG102 code snippets for network binding
var SampleCodeG102 = []CodeSample{
	// ListenTCP and ListenUDP with an unspecified IP bind to all interfaces
	{[]string{`
package main

import "net"

func main() {
	l1, _ := net.ListenTCP("tcp", &net.TCPAddr{Port: 8080})
	_ = l1
	l2, _ := net.ListenTCP("tcp", &net.TCPAddr{IP: net.IPv4zero, Port: 8080})
	_ = l2
	c1, _ := net.ListenUDP("udp", &net.UDPAddr{Port: 53})
	_ = c1
	l3, _ := net.ListenTCP("tcp", nil)
	_ = l3
}
`}, 4, gosec.NewConfig()},
	// Other statically unspecified IP forms for ListenTCP and ListenUDP
	{[]string{`
package main

import "net"

func main() {
	l1, _ := net.ListenTCP("tcp", &net.TCPAddr{IP: nil, Port: 8080})
	_ = l1
	l2, _ := net.ListenTCP("tcp", &net.TCPAddr{IP: net.IPv6zero, Port: 8080})
	_ = l2
	l3, _ := net.ListenTCP("tcp", &net.TCPAddr{IP: net.ParseIP("0.0.0.0"), Port: 8080})
	_ = l3
	l4, _ := net.ListenTCP("tcp", &net.TCPAddr{IP: net.ParseIP("::"), Port: 8080})
	_ = l4
	c1, _ := net.ListenUDP("udp", &net.UDPAddr{IP: net.IP{0, 0, 0, 0}, Port: 53})
	_ = c1
	tcpAddr, _ := net.ResolveTCPAddr("tcp", ":8080")
	l5, _ := net.ListenTCP("tcp", tcpAddr)
	_ = l5
	udpAddr, _ := net.ResolveUDPAddr("udp", "0.0.0.0:53")
	c2, _ := net.ListenUDP("udp", udpAddr)
	_ = c2
}
`}, 7, gosec.NewConfig()},
	// ListenTCP with a resolved variable holding a specific IP
	{[]string{`
package main

import "net"

func main() {
	addr := &net.TCPAddr{IP: net.ParseIP("127.0.0.1"), Port: 8080}
	l, _ := net.ListenTCP("tcp", addr)
	_ = l
}
`}, 0, gosec.NewConfig()},
	// ListenTCP and ListenUDP with a specific or unknown IP
	{[]string{`
package main

import "net"

func run(ip net.IP, addr *net.UDPAddr) {
	l, _ := net.ListenTCP("tcp", &net.TCPAddr{IP: net.ParseIP("127.0.0.1"), Port: 8080})
	_ = l
	c1, _ := net.ListenUDP("udp", &net.UDPAddr{IP: ip, Port: 53})
	_ = c1
	c2, _ := net.ListenUDP("udp", addr)
	_ = c2
}
`}, 0, gosec.NewConfig()},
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
	{[]string{`
// Bind to all interfaces with an address from net.JoinHostPort
package main

import (
	"context"
	"net"
	"os"
)

func main() {
	port := os.Getenv("PORT")
	net.Listen("tcp", net.JoinHostPort("0.0.0.0", port))
	net.Listen("tcp", net.JoinHostPort("", port))
	addr := net.JoinHostPort("::", "2000")
	net.ListenPacket("udp", addr)
	var lc net.ListenConfig
	lc.Listen(context.Background(), "tcp", net.JoinHostPort("0.0.0.0", port))
	tcpAddr, _ := net.ResolveTCPAddr("tcp", net.JoinHostPort("", port))
	net.ListenTCP("tcp", tcpAddr)
}
`}, 5, gosec.NewConfig()},
	{[]string{`
// net.JoinHostPort with a specific or an unknown host (no issue)
package main

import (
	"net"
	"os"
)

func main() {
	port := os.Getenv("PORT")
	net.Listen("tcp", net.JoinHostPort("127.0.0.1", port))
	net.Listen("tcp", net.JoinHostPort("::1", port))
	net.Listen("tcp", net.JoinHostPort(os.Getenv("HOST"), port))
	net.Listen("tcp", net.JoinHostPort(""+os.Getenv("HOST"), port))
	addr := net.JoinHostPort("localhost", port)
	addr = net.JoinHostPort(addr, port)
	net.Listen("tcp", addr)
}
`}, 0, gosec.NewConfig()},
	{[]string{`
// Bind to all interfaces with net.ListenIP
package main

import "net"

func main() {
	net.ListenIP("ip4:icmp", nil)
	net.ListenIP("ip4:icmp", &net.IPAddr{})
	net.ListenIP("ip4:icmp", &net.IPAddr{IP: net.IPv4zero})
	net.ListenIP("ip6:ipv6-icmp", &net.IPAddr{IP: net.ParseIP("::"), Zone: "eth0"})
	addr, _ := net.ResolveIPAddr("ip4", "0.0.0.0")
	net.ListenIP("ip4:icmp", addr)
}
`}, 5, gosec.NewConfig()},
	{[]string{`
// net.ListenIP with a specific or an unknown address (no issue)
package main

import (
	"net"
	"os"
)

func main() {
	net.ListenIP("ip4:icmp", &net.IPAddr{IP: net.ParseIP("127.0.0.1")})
	addr, _ := net.ResolveIPAddr("ip4", "127.0.0.1")
	net.ListenIP("ip4:icmp", addr)
	addr, _ = net.ResolveIPAddr("ip4", os.Getenv("HOST"))
	net.ListenIP("ip4:icmp", addr)
}
`}, 0, gosec.NewConfig()},
}
