package testutils

import gosec "github.com/securego/gosec/v2"

// SampleCodeG124 contains samples for detecting insecure HTTP cookie configuration.
var SampleCodeG124 = []CodeSample{
	// Positive: cookie with no security attributes set
	{
		Code: []string{`
package main

import "net/http"

func handler(w http.ResponseWriter, r *http.Request) {
	cookie := &http.Cookie{
		Name:  "session",
		Value: "abc123",
	}
	http.SetCookie(w, cookie)
}
`},
		Errors: 1,
		Config: gosec.NewConfig(),
	},
	// Positive: Secure=false explicitly
	{
		Code: []string{`
package main

import "net/http"

func handler(w http.ResponseWriter, r *http.Request) {
	cookie := &http.Cookie{
		Name:     "session",
		Value:    "abc123",
		Secure:   false,
		HttpOnly: true,
		SameSite: http.SameSiteStrictMode,
	}
	http.SetCookie(w, cookie)
}
`},
		Errors: 1,
		Config: gosec.NewConfig(),
	},
	// Positive: missing HttpOnly
	{
		Code: []string{`
package main

import "net/http"

func handler(w http.ResponseWriter, r *http.Request) {
	cookie := &http.Cookie{
		Name:     "session",
		Value:    "abc123",
		Secure:   true,
		SameSite: http.SameSiteLaxMode,
	}
	http.SetCookie(w, cookie)
}
`},
		Errors: 1,
		Config: gosec.NewConfig(),
	},
	// Negative: all security attributes set correctly
	{
		Code: []string{`
package main

import "net/http"

func handler(w http.ResponseWriter, r *http.Request) {
	cookie := &http.Cookie{
		Name:     "session",
		Value:    "abc123",
		Secure:   true,
		HttpOnly: true,
		SameSite: http.SameSiteStrictMode,
	}
	http.SetCookie(w, cookie)
}
`},
		Errors: 0,
		Config: gosec.NewConfig(),
	},
	// Negative: all security attributes set correctly with LaxMode
	{
		Code: []string{`
package main

import "net/http"

func handler(w http.ResponseWriter, r *http.Request) {
	cookie := &http.Cookie{
		Name:     "session",
		Value:    "abc123",
		Secure:   true,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
	}
	http.SetCookie(w, cookie)
}
`},
		Errors: 0,
		Config: gosec.NewConfig(),
	},
	// Negative: negating a known false value enables Secure
	{
		Code: []string{`
package main

import "net/http"

func handler(w http.ResponseWriter, r *http.Request) {
	x := false
	cookie := &http.Cookie{
		Name:     "session",
		Value:    "abc123",
		Secure:   !x,
		HttpOnly: true,
		SameSite: http.SameSiteStrictMode,
	}
	http.SetCookie(w, cookie)
}
`},
		Errors: 0,
		Config: gosec.NewConfig(),
	},
	// Negative: negating a known false value enables HttpOnly
	{
		Code: []string{`
package main

import "net/http"

func handler(w http.ResponseWriter, r *http.Request) {
	x := false
	cookie := &http.Cookie{
		Name:     "session",
		Value:    "abc123",
		Secure:   true,
		HttpOnly: !x,
		SameSite: http.SameSiteStrictMode,
	}
	http.SetCookie(w, cookie)
}
`},
		Errors: 0,
		Config: gosec.NewConfig(),
	},
	// Negative: nested negations preserve a known true value
	{
		Code: []string{`
package main

import "net/http"

func handler(w http.ResponseWriter, r *http.Request) {
	x := true
	cookie := &http.Cookie{
		Name:     "session",
		Value:    "abc123",
		Secure:   !!x,
		HttpOnly: !!x,
		SameSite: http.SameSiteStrictMode,
	}
	http.SetCookie(w, cookie)
}
`},
		Errors: 0,
		Config: gosec.NewConfig(),
	},
	// Positive: negating a known true value disables Secure
	{
		Code: []string{`
package main

import "net/http"

func handler(w http.ResponseWriter, r *http.Request) {
	x := true
	cookie := &http.Cookie{
		Name:     "session",
		Value:    "abc123",
		Secure:   !x,
		HttpOnly: true,
		SameSite: http.SameSiteStrictMode,
	}
	http.SetCookie(w, cookie)
}
`},
		Errors: 1,
		Config: gosec.NewConfig(),
	},
	// Positive: negating a known true value disables HttpOnly
	{
		Code: []string{`
package main

import "net/http"

func handler(w http.ResponseWriter, r *http.Request) {
	x := true
	cookie := &http.Cookie{
		Name:     "session",
		Value:    "abc123",
		Secure:   true,
		HttpOnly: !x,
		SameSite: http.SameSiteStrictMode,
	}
	http.SetCookie(w, cookie)
}
`},
		Errors: 1,
		Config: gosec.NewConfig(),
	},
	// Positive: an unknown negated Secure value is not assumed safe
	{
		Code: []string{`
package main

import "net/http"

func handler(w http.ResponseWriter, r *http.Request) {
	x := r.TLS == nil
	cookie := &http.Cookie{
		Name:     "session",
		Value:    "abc123",
		Secure:   !x,
		HttpOnly: true,
		SameSite: http.SameSiteStrictMode,
	}
	http.SetCookie(w, cookie)
}
`},
		Errors: 1,
		Config: gosec.NewConfig(),
	},
	// Positive: an unknown negated HttpOnly value is not assumed safe
	{
		Code: []string{`
package main

import "net/http"

func handler(w http.ResponseWriter, r *http.Request) {
	x := r.TLS == nil
	cookie := &http.Cookie{
		Name:     "session",
		Value:    "abc123",
		Secure:   true,
		HttpOnly: !x,
		SameSite: http.SameSiteStrictMode,
	}
	http.SetCookie(w, cookie)
}
`},
		Errors: 1,
		Config: gosec.NewConfig(),
	},
	// Negative: a cookie in a struct field that is completed after it is created
	{
		Code: []string{`
package main

import "net/http"

type session struct {
	cookie *http.Cookie
}

func (s *session) start(w http.ResponseWriter) {
	s.cookie = &http.Cookie{Name: "session"}
	s.cookie.Secure = true
	s.cookie.HttpOnly = true
	s.cookie.SameSite = http.SameSiteLaxMode
	http.SetCookie(w, s.cookie)
}
`},
		Errors: 0,
		Config: gosec.NewConfig(),
	},
	// Positive: a cookie in a struct field that is only partly completed
	{
		Code: []string{`
package main

import "net/http"

type session struct {
	cookie *http.Cookie
}

func (s *session) start(w http.ResponseWriter) {
	s.cookie = &http.Cookie{Name: "session"}
	s.cookie.Secure = true
	s.cookie.HttpOnly = true
	http.SetCookie(w, s.cookie)
}
`},
		Errors: 1,
		Config: gosec.NewConfig(),
	},
	// Positive: only the second cookie held by a struct field is completed
	{
		Code: []string{`
package main

import "net/http"

type session struct {
	cookie *http.Cookie
}

func (s *session) start(w http.ResponseWriter) {
	s.cookie = &http.Cookie{Name: "first"}
	http.SetCookie(w, s.cookie)
	s.cookie = &http.Cookie{
		Name:     "second",
		Secure:   true,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
	}
	s.cookie.Secure = true
	s.cookie.HttpOnly = true
	s.cookie.SameSite = http.SameSiteLaxMode
	http.SetCookie(w, s.cookie)
}
`},
		Errors: 1,
		Config: gosec.NewConfig(),
	},
	// Negative: a secure cookie changed by a closure that captures it
	{
		Code: []string{`
package main

import "net/http"

func handler(w http.ResponseWriter, r *http.Request) {
	cookie := &http.Cookie{
		Name:     "session",
		Secure:   true,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
	}
	setPath := func() { cookie.Path = r.URL.Path }
	setPath()
	http.SetCookie(w, cookie)
}
`},
		Errors: 0,
		Config: gosec.NewConfig(),
	},
	// Positive: a closure disables Secure on the cookie it captures
	{
		Code: []string{`
package main

import "net/http"

func handler(w http.ResponseWriter, r *http.Request) {
	cookie := &http.Cookie{
		Name:     "session",
		Secure:   true,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
	}
	allowHTTP := func() { cookie.Secure = false }
	allowHTTP()
	http.SetCookie(w, cookie)
}
`},
		Errors: 1,
		Config: gosec.NewConfig(),
	},
	// Negative: either of two secure cookies is changed
	{
		Code: []string{`
package main

import "net/http"

func handler(w http.ResponseWriter, r *http.Request) {
	var cookie *http.Cookie
	if r.URL.Path == "/admin" {
		cookie = &http.Cookie{
			Name:     "admin",
			Secure:   true,
			HttpOnly: true,
			SameSite: http.SameSiteLaxMode,
		}
	} else {
		cookie = &http.Cookie{
			Name:     "user",
			Secure:   true,
			HttpOnly: true,
			SameSite: http.SameSiteLaxMode,
		}
	}
	cookie.Value = "abc123"
	http.SetCookie(w, cookie)
}
`},
		Errors: 0,
		Config: gosec.NewConfig(),
	},
	// Positive: one of the two cookies has no security attributes
	{
		Code: []string{`
package main

import "net/http"

func handler(w http.ResponseWriter, r *http.Request) {
	var cookie *http.Cookie
	if r.URL.Path == "/admin" {
		cookie = &http.Cookie{
			Name:     "admin",
			Secure:   true,
			HttpOnly: true,
			SameSite: http.SameSiteLaxMode,
		}
	} else {
		cookie = &http.Cookie{Name: "user"}
	}
	cookie.Value = "abc123"
	http.SetCookie(w, cookie)
}
`},
		Errors: 1,
		Config: gosec.NewConfig(),
	},
	// Negative: an element of a slice is completed after it is created
	{
		Code: []string{`
package main

import "net/http"

func handler(w http.ResponseWriter, r *http.Request) {
	cookies := []*http.Cookie{{Name: "session"}}
	cookies[0].Secure = true
	cookies[0].HttpOnly = true
	cookies[0].SameSite = http.SameSiteLaxMode
	http.SetCookie(w, cookies[0])
}
`},
		Errors: 0,
		Config: gosec.NewConfig(),
	},
	// Negative: a copy keeps the attributes of the original cookie
	{
		Code: []string{`
package main

import "net/http"

func deleteCookie(w http.ResponseWriter, original *http.Cookie) {
	cookie := *original
	cookie.Value = ""
	cookie.MaxAge = -1
	http.SetCookie(w, &cookie)
}
`},
		Errors: 0,
		Config: gosec.NewConfig(),
	},
	// Positive: HttpOnly is disabled on a copy
	{
		Code: []string{`
package main

import "net/http"

func exposeCookie(w http.ResponseWriter, original *http.Cookie) {
	cookie := *original
	cookie.HttpOnly = false
	http.SetCookie(w, &cookie)
}
`},
		Errors: 1,
		Config: gosec.NewConfig(),
	},
	// Positive: the copied cookie has no security attributes
	{
		Code: []string{`
package main

import "net/http"

func handler(w http.ResponseWriter, r *http.Request) {
	base := http.Cookie{Name: "session"}
	cookie := base
	cookie.Value = "abc123"
	http.SetCookie(w, &cookie)
}
`},
		Errors: 1,
		Config: gosec.NewConfig(),
	},
	// Negative: changing the cookie that a function returns or receives
	{
		Code: []string{`
package main

import "net/http"

func newCookie() *http.Cookie {
	return &http.Cookie{
		Name:     "session",
		Secure:   true,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
	}
}

func setValue(cookie *http.Cookie, value string) {
	cookie.Value = value
}

func handler(w http.ResponseWriter, r *http.Request) {
	cookie := newCookie()
	cookie.Path = "/"
	setValue(cookie, "abc123")
	http.SetCookie(w, cookie)
}
`},
		Errors: 0,
		Config: gosec.NewConfig(),
	},
	// Positive: a parameter gets a Secure value that is not known to be true
	{
		Code: []string{`
package main

import "net/http"

func setSecure(cookie *http.Cookie, r *http.Request) {
	cookie.Secure = r.TLS != nil
}
`},
		Errors: 1,
		Config: gosec.NewConfig(),
	},
	// Positive: a parameter loses Secure on one of two paths
	{
		Code: []string{`
package main

import "net/http"

func setSecure(cookie *http.Cookie, r *http.Request) {
	if r.TLS == nil {
		cookie.Secure = false
	} else {
		cookie.Secure = true
	}
}
`},
		Errors: 1,
		Config: gosec.NewConfig(),
	},
	// Positive: SameSite is relaxed after the cookie is created
	{
		Code: []string{`
package main

import "net/http"

func handler(w http.ResponseWriter, r *http.Request) {
	cookie := &http.Cookie{
		Name:     "session",
		Secure:   true,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
	}
	cookie.SameSite = http.SameSiteNoneMode
	http.SetCookie(w, cookie)
}
`},
		Errors: 1,
		Config: gosec.NewConfig(),
	},
	// Negative: a cookie value that is completed after it is created
	{
		Code: []string{`
package main

import "net/http"

func handler(w http.ResponseWriter, r *http.Request) {
	cookie := http.Cookie{Name: "session"}
	cookie.Secure = true
	cookie.HttpOnly = true
	cookie.SameSite = http.SameSiteLaxMode
	http.SetCookie(w, &cookie)
}
`},
		Errors: 0,
		Config: gosec.NewConfig(),
	},
	// Positive: a cookie value that is only partly completed
	{
		Code: []string{`
package main

import "net/http"

func handler(w http.ResponseWriter, r *http.Request) {
	cookie := http.Cookie{Name: "session"}
	cookie.Secure = true
	cookie.HttpOnly = true
	http.SetCookie(w, &cookie)
}
`},
		Errors: 1,
		Config: gosec.NewConfig(),
	},
}
