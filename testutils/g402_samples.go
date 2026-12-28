package testutils

import "github.com/securego/gosec/v2"

// SampleCodeG402 - TLS settings
var SampleCodeG402 = []CodeSample{
	{[]string{`
// InsecureSkipVerify
package main

import (
	"crypto/tls"
	"fmt"
	"net/http"
)

func main() {
	tr := &http.Transport{
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
	}

	client := &http.Client{Transport: tr}
	_, err := client.Get("https://go.dev/")
	if err != nil {
		fmt.Println(err)
	}
}
`}, 1, gosec.NewConfig()},
	{[]string{`
// InsecureSkipVerify from variable
package main

import (
	"crypto/tls"
)

func main() {
	var conf tls.Config
	conf.InsecureSkipVerify = true
}
`}, 1, gosec.NewConfig()},
	{[]string{`
// MinVersion 0 is safe on Go 1.18+ (defaults to TLS 1.2)
package main

import (
	"crypto/tls"
	"fmt"
	"net/http"
)

func main() {
	tr := &http.Transport{
		TLSClientConfig: &tls.Config{MinVersion: 0},
	}
	client := &http.Client{Transport: tr}
	_, err := client.Get("https://go.dev/")
	if err != nil {
		fmt.Println(err)
	}
}
`}, 0, gosec.NewConfig()},
	{[]string{`
// Insecure minimum version
package main

import (
	"crypto/tls"
	"fmt"
)

func CaseNotError() *tls.Config {
	var v uint16 = tls.VersionTLS13

	return &tls.Config{
		MinVersion: v,
	}
}

func main() {
    a := CaseNotError()
	fmt.Printf("Debug: %v\n", a.MinVersion)
}
`}, 0, gosec.NewConfig()},
	{[]string{`
// Insecure minimum version
package main

import (
	"crypto/tls"
	"fmt"
)

func CaseNotError() *tls.Config {
	return &tls.Config{
		MinVersion: tls.VersionTLS13,
	}
}

func main() {
    a := CaseNotError()
	fmt.Printf("Debug: %v\n", a.MinVersion)
}
`}, 0, gosec.NewConfig()},
	{[]string{`
// MinVersion 0 is safe on Go 1.18+ (defaults to TLS 1.2)
package main
import (
	"crypto/tls"
	"fmt"
)

func CaseNotError() *tls.Config {
	var v = &tls.Config{
		MinVersion: 0,
	}
	return v
}

func main() {
    a := CaseNotError()
	fmt.Printf("Debug: %v\n", a.MinVersion)
}
`}, 0, gosec.NewConfig()},
	{[]string{`
// Unresolvable MinVersion from function call — safe on Go 1.18+
package main

import (
	"crypto/tls"
	"fmt"
)

func CaseNotError() *tls.Config {
	var v = &tls.Config{
		MinVersion: getVersion(),
	}
	return v
}

func getVersion() uint16 {
	return tls.VersionTLS12
}

func main() {
    a := CaseNotError()
	fmt.Printf("Debug: %v\n", a.MinVersion)
}
`}, 0, gosec.NewConfig()},
	{[]string{`
// Insecure minimum version
package main

import (
	"crypto/tls"
	"fmt"
	"net/http"
)

var theValue uint16 = 0x0304

func main() {
	tr := &http.Transport{
		TLSClientConfig: &tls.Config{MinVersion: theValue},
	}
	client := &http.Client{Transport: tr}
	_, err := client.Get("https://go.dev/")
	if err != nil {
		fmt.Println(err)
	}
}
`}, 0, gosec.NewConfig()},
	{[]string{`
// MaxVersion 0 means "use latest" which is safe
package main

import (
	"crypto/tls"
	"fmt"
	"net/http"
)

func main() {
	tr := &http.Transport{
		TLSClientConfig: &tls.Config{MaxVersion: 0},
	}
	client := &http.Client{Transport: tr}
	_, err := client.Get("https://go.dev/")
	if err != nil {
		fmt.Println(err)
	}
}
`}, 0, gosec.NewConfig()},
	{[]string{`
// Insecure ciphersuite selection
package main

import (
	"crypto/tls"
	"fmt"
	"net/http"
)

func main() {
	tr := &http.Transport{
		TLSClientConfig: &tls.Config{
			CipherSuites: []uint16{
				tls.TLS_RSA_WITH_AES_128_GCM_SHA256,
				tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
			},
		},
	}
	client := &http.Client{Transport: tr}
	_, err := client.Get("https://go.dev/")
	if err != nil {
		fmt.Println(err)
	}
}
`}, 1, gosec.NewConfig()},
	{[]string{`
// secure max version when min version is specified
package main

import (
	"crypto/tls"
	"fmt"
	"net/http"
)

func main() {
	tr := &http.Transport{
		TLSClientConfig: &tls.Config{
			MaxVersion: 0,
			MinVersion: tls.VersionTLS13,
		},
	}
	client := &http.Client{Transport: tr}
	_, err := client.Get("https://go.dev/")
	if err != nil {
		fmt.Println(err)
	}
}
`}, 0, gosec.NewConfig()},
	{[]string{`
package p0

import "crypto/tls"

func TlsConfig0() *tls.Config {
	var v uint16 = 0
	return &tls.Config{MinVersion: v}
}
`, `
package p0

import "crypto/tls"

func TlsConfig1() *tls.Config {
   return &tls.Config{MinVersion: 0x0304}
}
`}, 0, gosec.NewConfig()},
	{[]string{`
package main

import (
	"crypto/tls"
	"fmt"
)

func main() {
	cfg := tls.Config{
		MinVersion: MinVer,
	}
	fmt.Println("tls min version", cfg.MinVersion)
}
`, `
package main

import "crypto/tls"

const MinVer = tls.VersionTLS13
`}, 0, gosec.NewConfig()},
	{[]string{`
package main

import (
	"crypto/tls"
	cryptotls "crypto/tls"
)

func main() {
	_ = tls.Config{MinVersion: tls.VersionTLS12}
	_ = cryptotls.Config{MinVersion: cryptotls.VersionTLS12}
}
`}, 0, gosec.NewConfig()},
	{[]string{`
// InsecureSkipVerify with unary NOT (direct !false → true, high confidence)
package main

import "crypto/tls"

func main() {
	_ = &tls.Config{InsecureSkipVerify: !false}
}
`}, 1, gosec.NewConfig()},

	{[]string{`
// InsecureSkipVerify with unary NOT (direct !true → false, no issue)
package main

import "crypto/tls"

func main() {
	_ = &tls.Config{InsecureSkipVerify: !true}
}
`}, 0, gosec.NewConfig()},
	{[]string{`
// InsecureSkipVerify via const with NOT (resolves to true, high confidence)
package main

import "crypto/tls"

const skipVerify = !false

func main() {
	_ = &tls.Config{InsecureSkipVerify: skipVerify}
}
`}, 1, gosec.NewConfig()},
	{[]string{`
// PreferServerCipherSuites false (direct, medium severity)
package main

import "crypto/tls"

func main() {
	_ = &tls.Config{PreferServerCipherSuites: false}
}
`}, 1, gosec.NewConfig()},
	{[]string{`
// PreferServerCipherSuites with !true (resolves to false)
package main

import "crypto/tls"

func main() {
	_ = &tls.Config{PreferServerCipherSuites: !true}
}
`}, 1, gosec.NewConfig()},
	{[]string{`
// PreferServerCipherSuites true (no issue)
package main

import "crypto/tls"

func main() {
	_ = &tls.Config{PreferServerCipherSuites: true}
}
`}, 0, gosec.NewConfig()},
	{[]string{`
// MaxVersion explicitly low via variable
package main

import "crypto/tls"

func main() {
	var lowMax uint16 = tls.VersionTLS10
	_ = &tls.Config{MaxVersion: lowMax}
}
`}, 1, gosec.NewConfig()},
	{[]string{`
// MinVersion held in a local variable through a type conversion
package main

import "crypto/tls"

func main() {
	minVersion := uint16(tls.VersionTLS10)
	_ = &tls.Config{MinVersion: minVersion}
}
`}, 1, gosec.NewConfig()},
	{[]string{`
// MinVersion converted from an untyped local variable
package main

import "crypto/tls"

func main() {
	minVersion := tls.VersionTLS11
	_ = &tls.Config{MinVersion: uint16(minVersion)}
}
`}, 1, gosec.NewConfig()},
	{[]string{`
// MaxVersion held in a local variable through a type conversion
package main

import "crypto/tls"

func main() {
	maxVersion := uint16(tls.VersionTLS11)
	_ = &tls.Config{MinVersion: tls.VersionTLS12, MaxVersion: maxVersion}
}
`}, 1, gosec.NewConfig()},
	{[]string{`
// MinVersion variable wrapped in parentheses
package main

import "crypto/tls"

func main() {
	minVersion := uint16(tls.VersionTLS10)
	_ = &tls.Config{MinVersion: (minVersion)}
}
`}, 1, gosec.NewConfig()},
	{[]string{`
// MinVersion TLS 1.2 through a type conversion (no issue)
package main

import "crypto/tls"

func main() {
	minVersion := tls.VersionTLS12
	_ = &tls.Config{MinVersion: uint16(minVersion)}
}
`}, 0, gosec.NewConfig()},
	{[]string{`
// PreferServerCipherSuites unknown → low-confidence
package main

import "crypto/tls"

var prefer bool // unresolved

func main() {
	_ = &tls.Config{PreferServerCipherSuites: prefer}
}
`}, 1, gosec.NewConfig()},
	{[]string{`
// Explicitly insecure MinVersion (TLS 1.0) must still be flagged
package main

import "crypto/tls"

func main() {
	_ = &tls.Config{MinVersion: tls.VersionTLS10}
}
`}, 1, gosec.NewConfig()},
	{[]string{`
// MaxVersion 0 without MinVersion is safe (use latest)
package main

import "crypto/tls"

func main() {
	_ = &tls.Config{
		MaxVersion: 0,
		ServerName: "example.com",
	}
}
`}, 0, gosec.NewConfig()},
	{[]string{`
// InsecureSkipVerify set through a *tls.Config
package main

import "crypto/tls"

func main() {
	cfg := &tls.Config{}
	cfg.InsecureSkipVerify = true
	_ = cfg
}
`}, 1, gosec.NewConfig()},
	{[]string{`
// InsecureSkipVerify set on a nested *tls.Config field
package main

import (
	"crypto/tls"
	"net/http"
)

func main() {
	tr := &http.Transport{TLSClientConfig: &tls.Config{}}
	tr.TLSClientConfig.InsecureSkipVerify = true
	_ = tr
}
`}, 1, gosec.NewConfig()},
	{[]string{`
// InsecureSkipVerify false set through a *tls.Config (no issue)
package main

import "crypto/tls"

func main() {
	cfg := &tls.Config{}
	cfg.InsecureSkipVerify = false
	_ = cfg
}
`}, 0, gosec.NewConfig()},
	{[]string{`
// MinVersion too low set by assignment
package main

import "crypto/tls"

func main() {
	cfg := &tls.Config{}
	cfg.MinVersion = tls.VersionTLS10
	_ = cfg
}
`}, 1, gosec.NewConfig()},
	{[]string{`
// MaxVersion too low set by assignment
package main

import "crypto/tls"

func main() {
	var cfg tls.Config
	cfg.MaxVersion = tls.VersionTLS11
	_ = cfg
}
`}, 1, gosec.NewConfig()},
	{[]string{`
// MinVersion set by assignment is safe (no issue)
package main

import "crypto/tls"

func main() {
	cfg := &tls.Config{}
	cfg.MinVersion = tls.VersionTLS12
	_ = cfg
}
`}, 0, gosec.NewConfig()},
	{[]string{`
// MinVersion assigned on one config is not applied to the next tls.Config literal
package main

import "crypto/tls"

func legacy() tls.Config {
	var cfg tls.Config
	cfg.MinVersion = tls.VersionTLS10 // #nosec G402 -- legacy device
	return cfg
}

func modern() *tls.Config {
	return &tls.Config{ServerName: "example.com"}
}

func main() {
	_ = legacy()
	_ = modern()
}
`}, 0, gosec.NewConfig()},
	{[]string{`
// CurvePreferences without a post-quantum key exchange
package main

import "crypto/tls"

func main() {
	_ = &tls.Config{
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.CurveP256, tls.X25519},
	}
}
`}, 1, gosec.NewConfig()},
	{[]string{`
// CurvePreferences without a post-quantum key exchange set by assignment
package main

import "crypto/tls"

func main() {
	cfg := &tls.Config{MinVersion: tls.VersionTLS13}
	cfg.CurvePreferences = []tls.CurveID{tls.X25519}
	_ = cfg
}
`}, 1, gosec.NewConfig()},
	{[]string{`
// CurvePreferences unset keeps the default post-quantum key exchange (no issue)
package main

import "crypto/tls"

func main() {
	_ = &tls.Config{MinVersion: tls.VersionTLS13}
}
`}, 0, gosec.NewConfig()},
	{[]string{`
// CurvePreferences empty keeps the default (no issue)
package main

import "crypto/tls"

func main() {
	_ = &tls.Config{
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{},
	}
}
`}, 0, gosec.NewConfig()},
	{[]string{`
// CurvePreferences including a post-quantum key exchange (no issue)
package main

import "crypto/tls"

func main() {
	_ = &tls.Config{
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519, tls.CurveP256},
	}
}
`}, 0, gosec.NewConfig()},
	{[]string{`
// tls.Config literals with an elided type inside slice and map literals
package main

import "crypto/tls"

func main() {
	clients := []*tls.Config{{MinVersion: tls.VersionTLS13, InsecureSkipVerify: true}}
	servers := map[string]tls.Config{"legacy": {MinVersion: tls.VersionTLS10}}
	_, _ = clients, servers
}
`}, 2, gosec.NewConfig()},
	{[]string{`
// tls.Config literals with an elided type and safe settings (no issue)
package main

import "crypto/tls"

func main() {
	clients := []*tls.Config{{MinVersion: tls.VersionTLS13}}
	servers := map[string]tls.Config{"default": {MinVersion: tls.VersionTLS12}}
	_, _ = clients, servers
}
`}, 0, gosec.NewConfig()},
	{[]string{`
// Insecure cipher suites held in a local variable
package main

import "crypto/tls"

func main() {
	suites := []uint16{tls.TLS_RSA_WITH_RC4_128_SHA}
	_ = &tls.Config{MinVersion: tls.VersionTLS12, CipherSuites: suites}
}
`}, 1, gosec.NewConfig()},
	{[]string{`
// Insecure cipher suites held in a package-level variable
package main

import "crypto/tls"

var legacySuites = []uint16{
	tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
	tls.TLS_RSA_WITH_3DES_EDE_CBC_SHA,
}

func main() {
	_ = &tls.Config{MinVersion: tls.VersionTLS12, CipherSuites: legacySuites}
}
`}, 1, gosec.NewConfig()},
	{[]string{`
// Insecure cipher suite appended to the field of an existing tls.Config
package main

import "crypto/tls"

func main() {
	cfg := &tls.Config{MinVersion: tls.VersionTLS12}
	cfg.CipherSuites = append(cfg.CipherSuites, tls.TLS_RSA_WITH_RC4_128_SHA)
	_ = cfg
}
`}, 1, gosec.NewConfig()},
	{[]string{`
// Insecure cipher suites appended inside the tls.Config literal
package main

import "crypto/tls"

func main() {
	extra := []uint16{tls.TLS_ECDHE_RSA_WITH_RC4_128_SHA}
	_ = &tls.Config{
		MinVersion:   tls.VersionTLS12,
		CipherSuites: append([]uint16{tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256}, extra...),
	}
}
`}, 1, gosec.NewConfig()},
	{[]string{`
// Good cipher suites through a variable and an append (no issue)
package main

import "crypto/tls"

func main() {
	suites := []uint16{tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256}
	cfg := &tls.Config{MinVersion: tls.VersionTLS12, CipherSuites: suites}
	cfg.CipherSuites = append(cfg.CipherSuites, tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384)
	_ = cfg
}
`}, 0, gosec.NewConfig()},
	{[]string{`
// InsecureSkipVerify through a variable that is set to true after its declaration
package main

import (
	"crypto/tls"
	"os"
)

func main() {
	skip := false
	if os.Getenv("SKIP_VERIFY") != "" {
		skip = true
	}
	_ = &tls.Config{MinVersion: tls.VersionTLS13, InsecureSkipVerify: skip}
}
`}, 1, gosec.NewConfig()},
	{[]string{`
// InsecureSkipVerify through a package variable bound to a flag
package main

import (
	"crypto/tls"
	"flag"
)

var insecure = false

func main() {
	flag.BoolVar(&insecure, "insecure", insecure, "skip verification")
	flag.Parse()
	_ = &tls.Config{MinVersion: tls.VersionTLS13, InsecureSkipVerify: insecure}
}
`}, 1, gosec.NewConfig()},
	{[]string{`
// InsecureSkipVerify through constants that are false (no issue)
package main

import "crypto/tls"

const debug = false

var skip = debug

func main() {
	_ = &tls.Config{MinVersion: tls.VersionTLS13, InsecureSkipVerify: (false)}
	_ = &tls.Config{MinVersion: tls.VersionTLS13, InsecureSkipVerify: debug && !strict}
	_ = &tls.Config{MinVersion: tls.VersionTLS13, InsecureSkipVerify: skip}
}
`, `
package main

const strict = true
`}, 0, gosec.NewConfig()},
	{[]string{`
// MinVersion lowered in a later assignment after a safe initializer
package main

import (
	"crypto/tls"
	"os"
)

func main() {
	minVersion := uint16(tls.VersionTLS13)
	if os.Getenv("LEGACY_TLS") != "" {
		minVersion = tls.VersionTLS10
	}
	_ = &tls.Config{MinVersion: minVersion}
}
`}, 1, gosec.NewConfig()},
	{[]string{`
// MaxVersion set in a later assignment after a var declaration
package main

import "crypto/tls"

func main() {
	var maxVersion uint16
	maxVersion = tls.VersionTLS11
	_ = &tls.Config{MinVersion: tls.VersionTLS12, MaxVersion: maxVersion}
}
`}, 1, gosec.NewConfig()},
	{[]string{`
// Insecure cipher suite appended to a slice variable after declaration
package main

import "crypto/tls"

func main() {
	suites := []uint16{tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256}
	suites = append(suites, tls.TLS_RSA_WITH_RC4_128_SHA)
	_ = &tls.Config{MinVersion: tls.VersionTLS12, CipherSuites: suites}
}
`}, 1, gosec.NewConfig()},
	{[]string{`
// Package-level cipher suite variable populated with an insecure cipher in another file
package main

import "crypto/tls"

var pkgSuites = []uint16{tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256}

func main() {
	_ = &tls.Config{MinVersion: tls.VersionTLS12, CipherSuites: pkgSuites}
}
`, `
package main

import "crypto/tls"

func enableLegacy() {
	pkgSuites = append(pkgSuites, tls.TLS_RSA_WITH_3DES_EDE_CBC_SHA)
}
`}, 1, gosec.NewConfig()},
	{[]string{`
// Safe later assignments to MinVersion and CipherSuites variables (no issue)
package main

import "crypto/tls"

func main() {
	var minVersion uint16
	minVersion = tls.VersionTLS12
	suites := []uint16{tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256}
	suites = append(suites, tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384)
	_ = &tls.Config{MinVersion: minVersion, CipherSuites: suites}
}
`}, 0, gosec.NewConfig()},
	{[]string{`
// Local MinVersion and CipherSuites variables modified after the tls.Config literal (no issue)
package main

import "crypto/tls"

func main() {
	minVersion := uint16(tls.VersionTLS13)
	suites := []uint16{tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256}
	_ = &tls.Config{MinVersion: minVersion, CipherSuites: suites}
	minVersion = tls.VersionTLS10
	suites = append(suites, tls.TLS_RSA_WITH_RC4_128_SHA)
	_, _ = minVersion, suites
}
`}, 0, gosec.NewConfig()},
}
