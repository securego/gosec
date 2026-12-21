package testutils

import gosec "github.com/securego/gosec/v2"

// SampleCodeG409 contains samples for detecting comparisons of an HMAC digest
// that are not constant-time.
var SampleCodeG409 = []CodeSample{
	// Positive: digest compared with bytes.Equal
	{
		Code: []string{`
package main

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
)

func verify(key, message, signature []byte) bool {
	mac := hmac.New(sha256.New, key)
	mac.Write(message)
	return bytes.Equal(mac.Sum(nil), signature)
}
`},
		Errors: 1,
		Config: gosec.NewConfig(),
	},
	// Positive: hex encoded digest compared with ==
	{
		Code: []string{`
package main

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
)

func verify(key, message []byte, signature string) bool {
	mac := hmac.New(sha256.New, key)
	mac.Write(message)
	expected := hex.EncodeToString(mac.Sum(nil))
	return signature == expected
}
`},
		Errors: 1,
		Config: gosec.NewConfig(),
	},
	// Positive: prefixed digest compared with !=
	{
		Code: []string{`
package main

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
)

func verify(key, body []byte, header string) error {
	mac := hmac.New(sha256.New, key)
	mac.Write(body)
	expected := "sha256=" + hex.EncodeToString(mac.Sum(nil))
	if header != expected {
		return errors.New("invalid signature")
	}
	return nil
}
`},
		Errors: 1,
		Config: gosec.NewConfig(),
	},
	// Positive: digest returned by a helper function
	{
		Code: []string{`
package main

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
)

func sign(key, message []byte) []byte {
	mac := hmac.New(sha256.New, key)
	mac.Write(message)
	return mac.Sum(nil)
}

func verify(key, message, signature []byte) bool {
	return bytes.Equal(sign(key, message), signature)
}
`},
		Errors: 1,
		Config: gosec.NewConfig(),
	},
	// Positive: base64 encoded digest compared with strings.Compare
	{
		Code: []string{`
package main

import (
	"crypto/hmac"
	"crypto/sha512"
	"encoding/base64"
	"strings"
)

func verify(key, message []byte, signature string) bool {
	mac := hmac.New(sha512.New, key)
	mac.Write(message)
	expected := base64.StdEncoding.EncodeToString(mac.Sum(nil))
	return strings.Compare(expected, signature) == 0
}
`},
		Errors: 1,
		Config: gosec.NewConfig(),
	},
	// Positive: digest formatted with fmt.Sprintf and compared with strings.EqualFold
	{
		Code: []string{`
package main

import (
	"crypto/hmac"
	"crypto/sha256"
	"fmt"
	"strings"
)

func verify(key, message []byte, signature string) bool {
	mac := hmac.New(sha256.New, key)
	mac.Write(message)
	return strings.EqualFold(fmt.Sprintf("%x", mac.Sum(nil)), signature)
}
`},
		Errors: 1,
		Config: gosec.NewConfig(),
	},
	// Positive: digest returned by a method with several results
	{
		Code: []string{`
package main

import (
	"crypto/hmac"
	"crypto/sha256"
	"reflect"
)

type signer struct {
	key []byte
}

func (s *signer) sign(message []byte) (digest []byte, err error) {
	mac := hmac.New(sha256.New, s.key)
	if _, err = mac.Write(message); err != nil {
		return nil, err
	}
	digest = mac.Sum(nil)
	return
}

func (s *signer) verify(message, signature []byte) bool {
	expected, err := s.sign(message)
	if err != nil {
		return false
	}
	return reflect.DeepEqual(expected, signature)
}
`},
		Errors: 1,
		Config: gosec.NewConfig(),
	},
	// Positive: hash returned by a constructor and truncated digest
	{
		Code: []string{`
package main

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"hash"
)

func newMAC(key []byte) hash.Hash {
	return hmac.New(sha256.New, key)
}

func verify(key, message, tag []byte) bool {
	mac := newMAC(key)
	mac.Write(message)
	return bytes.Compare(mac.Sum(nil)[:16], tag) == 0
}
`},
		Errors: 1,
		Config: gosec.NewConfig(),
	},
	// Positive: digest converted to an array and compared with ==
	{
		Code: []string{`
package main

import (
	"crypto/hmac"
	"crypto/sha256"
)

func verify(key, message []byte, signature [sha256.Size]byte) bool {
	mac := hmac.New(sha256.New, key)
	mac.Write(message)
	return [sha256.Size]byte(mac.Sum(nil)) == signature
}
`},
		Errors: 1,
		Config: gosec.NewConfig(),
	},
	// Positive: digest compared with slices.Equal
	{
		Code: []string{`
package main

import (
	"crypto/hmac"
	"crypto/sha256"
	"slices"
)

func verify(key, message, signature []byte) bool {
	mac := hmac.New(sha256.New, key)
	mac.Write(message)
	expected := mac.Sum(nil)
	return slices.Equal(expected, signature)
}
`},
		Errors: 1,
		Config: gosec.NewConfig(),
	},
	// Positive: digest captured by a closure
	{
		Code: []string{`
package main

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
)

func protect(key []byte, next http.Handler) http.Handler {
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte("service"))
	token := hex.EncodeToString(mac.Sum(nil))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Token") != token {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		next.ServeHTTP(w, r)
	})
}
`},
		Errors: 1,
		Config: gosec.NewConfig(),
	},
	// Positive: digest assigned inside a closure
	{
		Code: []string{`
package main

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"sync"
)

func verify(key, message, signature []byte) bool {
	var (
		once     sync.Once
		expected []byte
	)
	once.Do(func() {
		mac := hmac.New(sha256.New, key)
		mac.Write(message)
		expected = mac.Sum(nil)
	})
	return bytes.Equal(expected, signature)
}
`},
		Errors: 1,
		Config: gosec.NewConfig(),
	},
	// Positive: digest passed to a helper that compares it
	{
		Code: []string{`
package main

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
)

func sameSignature(expected, actual string) bool {
	return expected == actual
}

func verify(key, message []byte, signature string) bool {
	mac := hmac.New(sha256.New, key)
	mac.Write(message)
	return sameSignature(hex.EncodeToString(mac.Sum(nil)), signature)
}
`},
		Errors: 1,
		Config: gosec.NewConfig(),
	},
	// Positive: digest encoded by a helper of the package
	{
		Code: []string{`
package main

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
)

func encode(data []byte) string {
	return base64.RawURLEncoding.EncodeToString(data)
}

func verify(key, message []byte, signature string) bool {
	mac := hmac.New(sha256.New, key)
	mac.Write(message)
	return encode(mac.Sum(nil)) == signature
}
`},
		Errors: 1,
		Config: gosec.NewConfig(),
	},
	// Positive: hash passed to a helper and digest returned by a generic function
	{
		Code: []string{`
package main

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"hash"
)

func digest[T ~[]byte | ~string](mac hash.Hash, message T) []byte {
	mac.Write([]byte(message))
	return mac.Sum(nil)
}

func verify(key []byte, message string, signature []byte) bool {
	return bytes.Equal(digest(hmac.New(sha256.New, key), message), signature)
}
`},
		Errors: 1,
		Config: gosec.NewConfig(),
	},
	// Positive: hash chosen in a branch, digest compared by bytes.Equal and by a switch case
	{
		Code: []string{`
package main

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/hex"
	"hash"
)

func verify(algorithm string, key, message, raw []byte, encoded string) bool {
	var mac hash.Hash
	if algorithm == "sha1" {
		mac = hmac.New(sha1.New, key)
	} else {
		mac = hmac.New(sha256.New, key)
	}
	mac.Write(message)
	expected := mac.Sum(nil)
	if raw != nil {
		return bytes.Equal(raw, expected)
	}
	switch encoded {
	case hex.EncodeToString(expected):
		return true
	}
	return false
}
`},
		Errors: 2,
		Config: gosec.NewConfig(),
	},
	// Positive: digest encoded into a buffer and returned by a method
	{
		Code: []string{`
package main

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
)

type client struct {
	key     []byte
	message []byte
}

func (c *client) signature() []byte {
	mac := hmac.New(sha256.New, c.key)
	mac.Write(c.message)
	sum := mac.Sum(nil)
	encoded := make([]byte, base64.StdEncoding.EncodedLen(len(sum)))
	base64.StdEncoding.Encode(encoded, sum)
	return encoded
}

func (c *client) verify(received []byte) bool {
	return bytes.Equal(c.signature(), received)
}
`},
		Errors: 1,
		Config: gosec.NewConfig(),
	},
	// Positive: digest copied into an array
	{
		Code: []string{`
package main

import (
	"crypto/hmac"
	"crypto/sha256"
)

func tag(key, message []byte) (out [sha256.Size]byte) {
	mac := hmac.New(sha256.New, key)
	mac.Write(message)
	copy(out[:], mac.Sum(nil))
	return out
}

func verify(key, message []byte, received [sha256.Size]byte) bool {
	return tag(key, message) == received
}
`},
		Errors: 1,
		Config: gosec.NewConfig(),
	},
	// Positive: digest written by Sum into an array and hex encoded into a buffer
	{
		Code: []string{`
package main

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
)

func verify(key, message []byte, signature string) bool {
	mac := hmac.New(sha256.New, key)
	mac.Write(message)
	var sum [sha256.Size]byte
	mac.Sum(sum[:0])
	encoded := make([]byte, hex.EncodedLen(len(sum)))
	hex.Encode(encoded, sum[:])
	return string(encoded) == signature
}
`},
		Errors: 1,
		Config: gosec.NewConfig(),
	},
	// Positive: digest appended to a prefix by an encoder
	{
		Code: []string{`
package main

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
)

func verify(key, message, signature []byte) bool {
	mac := hmac.New(sha256.New, key)
	mac.Write(message)
	expected := hex.AppendEncode([]byte("sha256="), mac.Sum(nil))
	return !bytes.Equal(expected, signature)
}
`},
		Errors: 1,
		Config: gosec.NewConfig(),
	},
	// Positive: digest passed to a generic helper that compares it
	{
		Code: []string{`
package main

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
)

func same[T any](label T, expected, actual []byte) bool {
	_ = label
	return bytes.Equal(expected, actual)
}

func verify(key, message, signature []byte) bool {
	mac := hmac.New(sha256.New, key)
	mac.Write(message)
	return same("webhook", mac.Sum(nil), signature)
}
`},
		Errors: 1,
		Config: gosec.NewConfig(),
	},
	// Positive: digest passed to a recursive helper that compares it
	{
		Code: []string{`
package main

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"strings"
)

func matches(expected, actual string, attempts int) bool {
	if attempts == 0 {
		return false
	}
	if expected == actual {
		return true
	}
	return matches(expected, strings.TrimSpace(actual), attempts-1)
}

func verify(key, message []byte, signature string) bool {
	mac := hmac.New(sha256.New, key)
	mac.Write(message)
	return matches(hex.EncodeToString(mac.Sum(nil)), signature, 2)
}
`},
		Errors: 1,
		Config: gosec.NewConfig(),
	},
	// Positive: hash parameter captured by a closure that returns the digest
	{
		Code: []string{`
package main

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"hash"
)

func matches(mac hash.Hash, message, signature []byte) bool {
	sum := func() []byte {
		mac.Write(message)
		return mac.Sum(nil)
	}
	return bytes.Equal(sum(), signature)
}

func verify(key, message, signature []byte) bool {
	return matches(hmac.New(sha256.New, key), message, signature)
}
`},
		Errors: 1,
		Config: gosec.NewConfig(),
	},
	// Positive: digest converted to a named type and read back from an interface
	{
		Code: []string{`
package main

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
)

type signature string

func verify(key, message []byte, received signature) bool {
	mac := hmac.New(sha256.New, key)
	mac.Write(message)
	var expected any = signature(hex.EncodeToString(mac.Sum(nil)))
	value, ok := expected.(signature)
	return ok && value == received
}
`},
		Errors: 1,
		Config: gosec.NewConfig(),
	},
	// Positive: hash passed as another interface
	{
		Code: []string{`
package main

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"hash"
	"io"
)

func sum(w io.Writer, message []byte) []byte {
	w.Write(message)
	return w.(hash.Hash).Sum(nil)
}

func verify(key, message, signature []byte) bool {
	return bytes.Equal(sum(hmac.New(sha256.New, key), message), signature)
}
`},
		Errors: 1,
		Config: gosec.NewConfig(),
	},
	// Positive: digest appended to a version prefix
	{
		Code: []string{`
package main

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
)

func verify(key, message, signature []byte) bool {
	mac := hmac.New(sha256.New, key)
	mac.Write(message)
	expected := append([]byte("v1,"), mac.Sum(nil)...)
	return bytes.Equal(expected, signature)
}
`},
		Errors: 1,
		Config: gosec.NewConfig(),
	},
	// Positive: digest encoded after a prefix inside a buffer
	{
		Code: []string{`
package main

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
)

func verify(key, message []byte, signature string) bool {
	mac := hmac.New(sha256.New, key)
	mac.Write(message)
	buffer := make([]byte, len("sha256=")+hex.EncodedLen(sha256.Size))
	copy(buffer, "sha256=")
	hex.Encode(buffer[len("sha256="):], mac.Sum(nil))
	return string(buffer) == signature
}
`},
		Errors: 1,
		Config: gosec.NewConfig(),
	},
	// Positive: other encoders and comparison functions
	{
		Code: []string{`
package main

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base32"
	"encoding/base64"
	"slices"
	"strings"
)

func digest(key, message []byte) []byte {
	mac := hmac.New(sha256.New, key)
	mac.Write(message)
	return mac.Sum(nil)
}

func verify(key, message, signature []byte, text string) bool {
	sum := digest(key, message)
	encoded := base32.StdEncoding.EncodeToString(sum)
	if strings.ToUpper(encoded) == text || strings.ToLower(encoded) == text {
		return true
	}
	if bytes.EqualFold(base64.StdEncoding.AppendEncode(nil, sum), signature) {
		return true
	}
	if slices.Compare(base32.StdEncoding.AppendEncode(nil, bytes.Clone(sum)), signature) == 0 {
		return true
	}
	buffer := make([]byte, base32.StdEncoding.EncodedLen(len(sum)))
	base32.StdEncoding.Encode(buffer, slices.Clone(sum))
	return bytes.Equal(buffer, signature)
}
`},
		Errors: 5,
		Config: gosec.NewConfig(),
	},
	// Positive: digest returned by a recursive helper that rotates its parameters
	{
		Code: []string{`
package main

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
)

func firstSet(first, second, third string, tries int) string {
	if first != "" || tries == 0 {
		return first
	}
	return firstSet(second, third, first, tries-1)
}

func verify(key, message []byte, override, legacy, signature string) bool {
	mac := hmac.New(sha256.New, key)
	mac.Write(message)
	expected := hex.EncodeToString(mac.Sum(nil))
	return firstSet(override, legacy, expected, 2) == signature
}
`},
		Errors: 1,
		Config: gosec.NewConfig(),
	},
	// Positive: digest returned by a function and by the one that calls it back
	{
		Code: []string{`
package main

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
)

func ratchet(key []byte, parts [][]byte) []byte {
	mac := hmac.New(sha256.New, key)
	mac.Write(parts[0])
	if len(parts) == 1 {
		return mac.Sum(nil)
	}
	return advance(mac.Sum(nil), parts)
}

func advance(key []byte, parts [][]byte) []byte {
	return ratchet(key, parts[1:])
}

func verify(key []byte, parts [][]byte, tag []byte) bool {
	return bytes.Equal(ratchet(key, parts), tag)
}

func verifyRest(key []byte, parts [][]byte, tag []byte) bool {
	return bytes.Equal(advance(key, parts), tag)
}
`},
		Errors: 2,
		Config: gosec.NewConfig(),
	},
	// Positive: digest returned by two functions that call each other
	{
		Code: []string{`
package main

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
)

func derive(key []byte, scope []string) []byte {
	if len(scope) == 0 {
		return key
	}
	return deriveNext(key, scope)
}

func deriveNext(key []byte, scope []string) []byte {
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(scope[0]))
	return derive(mac.Sum(nil), scope[1:])
}

func verifyKey(secret []byte, scope []string, signingKey []byte) bool {
	return bytes.Equal(derive(secret, scope), signingKey)
}

func verifyNextKey(secret []byte, scope []string, signingKey []byte) bool {
	return bytes.Equal(deriveNext(secret, scope), signingKey)
}
`},
		Errors: 2,
		Config: gosec.NewConfig(),
	},
	// Positive: digest passed on by two helpers that call each other and both compare it
	{
		Code: []string{`
package main

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"strings"
)

func matches(expected, actual string, attempts int) bool {
	if expected == actual {
		return true
	}
	return matchesTrimmed(expected, actual, attempts)
}

func matchesTrimmed(expected, actual string, attempts int) bool {
	if attempts == 0 {
		return false
	}
	if expected == strings.TrimSpace(actual) {
		return true
	}
	return matches(expected, strings.ToLower(actual), attempts-1)
}

func verify(key, message []byte, signature string) bool {
	mac := hmac.New(sha256.New, key)
	mac.Write(message)
	return matches(hex.EncodeToString(mac.Sum(nil)), signature, 2)
}
`},
		Errors: 2,
		Config: gosec.NewConfig(),
	},
	// Positive: digest compared with == and != by generic helpers
	{
		Code: []string{`
package main

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
)

func same[T comparable](expected, actual T) bool {
	return expected == actual
}

func differs[S ~string](expected, actual S) bool {
	return expected != actual
}

func verify(key, message []byte, signature string, tag [sha256.Size]byte) bool {
	mac := hmac.New(sha256.New, key)
	mac.Write(message)
	sum := mac.Sum(nil)
	if differs(hex.EncodeToString(sum), signature) {
		return false
	}
	return same([sha256.Size]byte(sum), tag)
}
`},
		Errors: 2,
		Config: gosec.NewConfig(),
	},
	// Positive: digest converted, encoded and prefixed by generic helpers
	{
		Code: []string{`
package main

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
)

func encode[T ~[]byte | ~string](value T) string {
	return hex.EncodeToString([]byte(value))
}

func prefixed[S ~string](prefix, value S) S {
	return prefix + value
}

func verify(key, message []byte, signature string) bool {
	mac := hmac.New(sha256.New, key)
	mac.Write(message)
	return prefixed("sha256=", encode(mac.Sum(nil))) == signature
}
`},
		Errors: 1,
		Config: gosec.NewConfig(),
	},
	// Positive: digest of one helper compared by two functions
	{
		Code: []string{`
package main

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
)

func sign(key, message []byte) []byte {
	mac := hmac.New(sha256.New, key)
	mac.Write(message)
	return mac.Sum(nil)
}

func verify(key, message, signature []byte) bool {
	return bytes.Equal(sign(key, message), signature)
}

func verifyHex(key, message []byte, signature string) bool {
	return hex.EncodeToString(sign(key, message)) == signature
}
`},
		Errors: 2,
		Config: gosec.NewConfig(),
	},
	// Positive: digest that is the second result of a helper
	{
		Code: []string{`
package main

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
)

func sign(key, message []byte) (string, string) {
	mac := hmac.New(sha256.New, key)
	mac.Write(message)
	return "v1", hex.EncodeToString(mac.Sum(nil))
}

func verify(key, message []byte, version, signature string) bool {
	expectedVersion, expected := sign(key, message)
	if expectedVersion != version {
		return false
	}
	return expected == signature
}
`},
		Errors: 1,
		Config: gosec.NewConfig(),
	},
	// Positive: digest returned by one of several return statements
	{
		Code: []string{`
package main

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
)

func token(key, message []byte, mode string) string {
	if mode == "plain" {
		return hex.EncodeToString(message)
	}
	if mode == "signed" {
		mac := hmac.New(sha256.New, key)
		mac.Write(message)
		return hex.EncodeToString(mac.Sum(nil))
	}
	return ""
}

func verify(key, message []byte, received string) bool {
	return token(key, message, "signed") == received
}
`},
		Errors: 1,
		Config: gosec.NewConfig(),
	},
	// Positive: digest captured by a closure inside another closure
	{
		Code: []string{`
package main

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
)

func protect(key []byte, next http.Handler) func(string) http.Handler {
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte("service"))
	token := hex.EncodeToString(mac.Sum(nil))
	return func(header string) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get(header) != token {
				http.Error(w, "forbidden", http.StatusForbidden)
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}
`},
		Errors: 1,
		Config: gosec.NewConfig(),
	},
	// Positive: digest followed by a suffix
	{
		Code: []string{`
package main

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
)

func verify(key, message []byte, timestamp, header string) bool {
	mac := hmac.New(sha256.New, key)
	mac.Write(message)
	expected := hex.EncodeToString(mac.Sum(nil)) + "," + timestamp
	return expected == header
}
`},
		Errors: 1,
		Config: gosec.NewConfig(),
	},
	// Positive: digest passed to helpers that a go and a defer statement call
	{
		Code: []string{`
package main

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
)

func sign(key, message []byte) string {
	mac := hmac.New(sha256.New, key)
	mac.Write(message)
	return hex.EncodeToString(mac.Sum(nil))
}

func compare(expected, actual string, result chan<- bool) {
	result <- expected == actual
}

func record(expected, actual string, failed *bool) {
	*failed = expected != actual
}

func verifyAsync(key, message []byte, signature string) <-chan bool {
	result := make(chan bool, 1)
	go compare(sign(key, message), signature, result)
	return result
}

func verifyDeferred(key, message []byte, signature string) (failed bool) {
	defer record(sign(key, message), signature, &failed)
	return false
}
`},
		Errors: 2,
		Config: gosec.NewConfig(),
	},
	// Negative: digest compared with hmac.Equal
	{
		Code: []string{`
package main

import (
	"crypto/hmac"
	"crypto/sha256"
)

func verify(key, message, signature []byte) bool {
	mac := hmac.New(sha256.New, key)
	mac.Write(message)
	return hmac.Equal(mac.Sum(nil), signature)
}
`},
		Errors: 0,
		Config: gosec.NewConfig(),
	},
	// Negative: encoded digest compared with subtle.ConstantTimeCompare
	{
		Code: []string{`
package main

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
)

func verify(key, message []byte, signature string) bool {
	mac := hmac.New(sha256.New, key)
	mac.Write(message)
	expected := hex.EncodeToString(mac.Sum(nil))
	return subtle.ConstantTimeCompare([]byte(expected), []byte(signature)) == 1
}
`},
		Errors: 0,
		Config: gosec.NewConfig(),
	},
	// Negative: length, nil and empty checks around a constant-time comparison
	{
		Code: []string{`
package main

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
)

func verify(key, message []byte, signature string) bool {
	if signature == "" {
		return false
	}
	mac := hmac.New(sha256.New, key)
	mac.Write(message)
	sum := mac.Sum(nil)
	if sum == nil || len(sum) != sha256.Size {
		return false
	}
	expected := hex.EncodeToString(sum)
	if expected == "" || len(expected) != len(signature) {
		return false
	}
	return hmac.Equal([]byte(expected), []byte(signature))
}
`},
		Errors: 0,
		Config: gosec.NewConfig(),
	},
	// Negative: digest compared with a constant
	{
		Code: []string{`
package main

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
)

const knownAnswer = "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"

func selfTest(key, message []byte) bool {
	mac := hmac.New(sha256.New, key)
	mac.Write(message)
	sum := mac.Sum(nil)
	return hex.EncodeToString(sum) == knownAnswer && !bytes.Equal(sum, []byte("placeholder"))
}
`},
		Errors: 0,
		Config: gosec.NewConfig(),
	},
	// Negative: digest of a plain hash is not an HMAC
	{
		Code: []string{`
package main

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
)

func checksum(data []byte) []byte {
	h := sha256.New()
	h.Write(data)
	return h.Sum(nil)
}

func sameContent(a, b []byte) bool {
	return bytes.Equal(checksum(a), checksum(b))
}

func verify(key, message, signature []byte) bool {
	mac := hmac.New(sha256.New, key)
	mac.Write(message)
	return hmac.Equal(mac.Sum(nil), signature)
}
`},
		Errors: 0,
		Config: gosec.NewConfig(),
	},
	// Negative: unrelated comparisons next to a signed value
	{
		Code: []string{`
package main

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
)

func sign(key, message []byte) string {
	mac := hmac.New(sha256.New, key)
	mac.Write(message)
	return hex.EncodeToString(mac.Sum(nil))
}

func handle(w http.ResponseWriter, r *http.Request, key, body, previous []byte) {
	if r.Method != http.MethodPost || r.Header.Get("Content-Type") != r.Header.Get("Accept") {
		return
	}
	if bytes.Equal(body, previous) {
		return
	}
	w.Header().Set("X-Signature", sign(key, body))
}
`},
		Errors: 0,
		Config: gosec.NewConfig(),
	},
	// Negative: a helper is only tainted for the call that passes the digest
	{
		Code: []string{`
package main

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
)

func encode(data []byte) string {
	return hex.EncodeToString(data)
}

func sameName(first, second []byte) bool {
	return encode(first) == encode(second)
}

func verify(key, message []byte, signature string) bool {
	mac := hmac.New(sha256.New, key)
	mac.Write(message)
	return hmac.Equal([]byte(encode(mac.Sum(nil))), []byte(signature))
}
`},
		Errors: 0,
		Config: gosec.NewConfig(),
	},
	// Negative: recursive helper that never returns a digest
	{
		Code: []string{`
package main

import (
	"crypto/hmac"
	"crypto/sha256"
)

func pad(value string, width int) string {
	if len(value) >= width {
		return value
	}
	return pad("0"+value, width)
}

func sameCode(code, input string) bool {
	return pad(code, 6) == pad(input, 6)
}

func verify(key, message, signature []byte) bool {
	mac := hmac.New(sha256.New, key)
	mac.Write(message)
	return hmac.Equal(mac.Sum(nil), signature)
}
`},
		Errors: 0,
		Config: gosec.NewConfig(),
	},
	// Negative: buffer filled with the digest of a plain hash
	{
		Code: []string{`
package main

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
)

func sameChecksum(data []byte, checksum string) bool {
	sum := sha256.Sum256(data)
	encoded := make([]byte, hex.EncodedLen(len(sum)))
	hex.Encode(encoded, sum[:])
	return string(encoded) == checksum
}

func verify(key, message, signature []byte) bool {
	mac := hmac.New(sha256.New, key)
	mac.Write(message)
	return hmac.Equal(mac.Sum(nil), signature)
}
`},
		Errors: 0,
		Config: gosec.NewConfig(),
	},
	// Negative: another buffer compared next to a constant-time comparison
	{
		Code: []string{`
package main

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
)

func verify(key, message, signature, nonce, lastNonce []byte) bool {
	mac := hmac.New(sha256.New, key)
	mac.Write(message)
	expected := make([]byte, hex.EncodedLen(sha256.Size))
	hex.Encode(expected, mac.Sum(nil))
	seen := make([]byte, len(nonce))
	copy(seen, nonce)
	return hmac.Equal(expected, signature) && !bytes.Equal(seen, lastNonce)
}
`},
		Errors: 0,
		Config: gosec.NewConfig(),
	},
	// Negative: prefix that Sum appends the digest to
	{
		Code: []string{`
package main

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
)

func verify(key, message, signature, version []byte) bool {
	mac := hmac.New(sha256.New, key)
	mac.Write(message)
	header := make([]byte, 3, 3+sha256.Size)
	copy(header, "v1,")
	expected := mac.Sum(header)
	return bytes.Equal(header, version) && hmac.Equal(expected, signature)
}
`},
		Errors: 0,
		Config: gosec.NewConfig(),
	},
	// Negative: recursive helper that compares its own parameters
	{
		Code: []string{`
package main

import (
	"crypto/hmac"
	"crypto/sha256"
)

func sameName(first, second string, attempts int) bool {
	if first == second {
		return true
	}
	if attempts == 0 {
		return false
	}
	return sameName(second, first, attempts-1)
}

func verify(key, message, signature []byte, name, other string) bool {
	mac := hmac.New(sha256.New, key)
	mac.Write(message)
	return sameName(name, other, 1) && hmac.Equal(mac.Sum(nil), signature)
}
`},
		Errors: 0,
		Config: gosec.NewConfig(),
	},
	// Negative: generic helper that compares other values with ==
	{
		Code: []string{`
package main

import (
	"crypto/hmac"
	"crypto/sha256"
)

func same[T comparable](first, second T) bool {
	return first == second
}

func verify(key, message, signature []byte, name, other string) bool {
	mac := hmac.New(sha256.New, key)
	mac.Write(message)
	return same(name, other) && same(len(signature), sha256.Size) && hmac.Equal(mac.Sum(nil), signature)
}
`},
		Errors: 0,
		Config: gosec.NewConfig(),
	},
	// Negative: result and buffer of function values
	{
		Code: []string{`
package main

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
)

func verify(key, message, signature, nonce []byte, lastNonce func() []byte, decode func(dst, src []byte)) bool {
	decoded := make([]byte, len(nonce))
	decode(decoded, nonce)
	if bytes.Equal(decoded, lastNonce()) {
		return false
	}
	mac := hmac.New(sha256.New, key)
	mac.Write(message)
	return hmac.Equal(mac.Sum(nil), signature)
}
`},
		Errors: 0,
		Config: gosec.NewConfig(),
	},
	// Negative: pointers to digests compared by identity
	{
		Code: []string{`
package main

import (
	"crypto/hmac"
	"crypto/sha256"
)

func seen(entries []*[sha256.Size]byte, current *[sha256.Size]byte) bool {
	for _, entry := range entries {
		if entry != current && hmac.Equal(entry[:], current[:]) {
			return true
		}
	}
	return false
}

func register(key, message []byte, entries []*[sha256.Size]byte) ([]*[sha256.Size]byte, bool) {
	tag := new([sha256.Size]byte)
	mac := hmac.New(sha256.New, key)
	mac.Write(message)
	mac.Sum(tag[:0])
	entries = append(entries, tag)
	return entries, seen(entries, tag)
}
`},
		Errors: 0,
		Config: gosec.NewConfig(),
	},
	// Negative: size of the hash and length of the digest
	{
		Code: []string{`
package main

import (
	"crypto/hmac"
	"crypto/sha256"
	"fmt"
)

func verify(key, message, signature []byte, size, length string) bool {
	mac := hmac.New(sha256.New, key)
	mac.Write(message)
	sum := mac.Sum(nil)
	if fmt.Sprintf("%d", mac.Size()) != size || fmt.Sprintf("%d", len(sum)) != length {
		return false
	}
	return hmac.Equal(sum, signature)
}
`},
		Errors: 0,
		Config: gosec.NewConfig(),
	},
	// Negative: closure that reads a hash parameter which is never an HMAC
	{
		Code: []string{`
package main

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"hash"
)

func matches(h hash.Hash, message, checksum []byte) bool {
	sum := func() []byte {
		h.Write(message)
		return h.Sum(nil)
	}
	return bytes.Equal(sum(), checksum)
}

func verify(key, message, signature, checksum []byte) bool {
	mac := hmac.New(sha256.New, key)
	mac.Write(message)
	return matches(sha256.New(), message, checksum) && hmac.Equal(mac.Sum(nil), signature)
}
`},
		Errors: 0,
		Config: gosec.NewConfig(),
	},
	// Negative: helper whose result depends on two parameters
	{
		Code: []string{`
package main

import (
	"crypto/hmac"
	"crypto/sha256"
)

func join(prefix, name string) string {
	return prefix + "/" + name
}

func verify(key, message, signature []byte, prefix, name, path string) bool {
	mac := hmac.New(sha256.New, key)
	mac.Write(message)
	return join(prefix, name) == path && hmac.Equal(mac.Sum(nil), signature)
}
`},
		Errors: 0,
		Config: gosec.NewConfig(),
	},
	// Negative: package that does not use crypto/hmac
	{
		Code: []string{`
package main

import (
	"bytes"
	"crypto/sha256"
)

func sameDigest(data, digest []byte) bool {
	sum := sha256.Sum256(data)
	return bytes.Equal(sum[:], digest)
}
`},
		Errors: 0,
		Config: gosec.NewConfig(),
	},
}
