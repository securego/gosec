package testutils

import gosec "github.com/securego/gosec/v2"

// SampleCodeG709 contains samples for detecting unsafe deserialization of untrusted data.
var SampleCodeG709 = []CodeSample{
	// Positive: gob.NewDecoder with tainted reader from user input
	{
		Code: []string{`
package main

import (
	"encoding/gob"
	"net/http"
	"strings"
)

type User struct {
	Name string
	Role string
}

func handler(w http.ResponseWriter, r *http.Request) {
	data := r.FormValue("data")
	dec := gob.NewDecoder(strings.NewReader(data))
	var user User
	dec.Decode(&user)
	_ = user
}
`},
		Errors: 1,
		Config: gosec.NewConfig(),
	},
	// Positive: xml.NewDecoder with tainted reader from user input
	{
		Code: []string{`
package main

import (
	"encoding/xml"
	"net/http"
	"strings"
)

type Payload struct {
	XMLName xml.Name
	Data    string
}

func handler(w http.ResponseWriter, r *http.Request) {
	data := r.URL.Query().Get("xml")
	dec := xml.NewDecoder(strings.NewReader(data))
	var p Payload
	dec.Decode(&p)
	_ = p
}
`},
		Errors: 1,
		Config: gosec.NewConfig(),
	},
	// Positive: xml.Unmarshal with tainted bytes from user input
	{
		Code: []string{`
package main

import (
	"encoding/xml"
	"net/http"
)

type Config struct {
	Key   string
	Value string
}

func handler(w http.ResponseWriter, r *http.Request) {
	data := r.FormValue("payload")
	var cfg Config
	xml.Unmarshal([]byte(data), &cfg)
	_ = cfg
}
`},
		Errors: 1,
		Config: gosec.NewConfig(),
	},
	// Negative: gob.NewDecoder from a local file (not an HTTP source)
	{
		Code: []string{`
package main

import (
	"encoding/gob"
	"os"
)

type User struct {
	Name string
}

func main() {
	f, _ := os.Open("data.gob")
	defer f.Close()
	var user User
	dec := gob.NewDecoder(f)
	dec.Decode(&user)
	_ = user
}
`},
		Errors: 0,
		Config: gosec.NewConfig(),
	},
	// Negative: encoding/json (not flagged — too common, low risk)
	{
		Code: []string{`
package main

import (
	"encoding/json"
	"net/http"
)

type User struct {
	Name string
}

func handler(w http.ResponseWriter, r *http.Request) {
	data := r.FormValue("data")
	var user User
	json.Unmarshal([]byte(data), &user)
	_ = user
}
`},
		Errors: 0,
		Config: gosec.NewConfig(),
	},

	// Positive: go.yaml.in/yaml/v3 Unmarshal with tainted bytes
	{
		Code: []string{`
package main

import (
	"net/http"

	"go.yaml.in/yaml/v3"
)

type Config struct {
	Key   string
	Value string
}

func handler(w http.ResponseWriter, r *http.Request) {
	data := r.FormValue("payload")
	var cfg Config
	yaml.Unmarshal([]byte(data), &cfg)
	_ = cfg
}
`},
		Errors: 1,
		Config: gosec.NewConfig(),
	},
	// Positive: go.yaml.in/yaml/v3 NewDecoder with tainted reader
	{
		Code: []string{`
package main

import (
	"net/http"
	"strings"

	"go.yaml.in/yaml/v3"
)

type Config struct {
	Key string
}

func handler(w http.ResponseWriter, r *http.Request) {
	data := r.URL.Query().Get("yaml")
	dec := yaml.NewDecoder(strings.NewReader(data))
	var cfg Config
	dec.Decode(&cfg)
	_ = cfg
}
`},
		Errors: 1,
		Config: gosec.NewConfig(),
	},
	// Positive: go.yaml.in/yaml/v4 Load with tainted bytes
	{
		Code: []string{`
package main

import (
	"net/http"

	"go.yaml.in/yaml/v4"
)

type Config struct {
	Key string
}

func handler(w http.ResponseWriter, r *http.Request) {
	data := r.FormValue("payload")
	var cfg Config
	yaml.Load([]byte(data), &cfg)
	_ = cfg
}
`},
		Errors: 1,
		Config: gosec.NewConfig(),
	},
	// Negative: go.yaml.in/yaml/v3 Unmarshal of a constant document
	{
		Code: []string{`
package main

import "go.yaml.in/yaml/v3"

type Config struct {
	Key string
}

func main() {
	var cfg Config
	yaml.Unmarshal([]byte("key: value\n"), &cfg)
	_ = cfg
}
`},
		Errors: 0,
		Config: gosec.NewConfig(),
	},
}
