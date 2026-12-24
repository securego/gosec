// (c) Copyright 2016 Hewlett Packard Enterprise Development LP
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package rules

import (
	"go/ast"
	"go/constant"
	"go/token"
	"net"
	"strings"

	"github.com/securego/gosec/v2"
	"github.com/securego/gosec/v2/issue"
)

// Looks for net.Listen("0.0.0.0"), net.Listen("[::]:8080") or net.Listen(":8080")
type bindsToAllNetworkInterfaces struct {
	callListRule
	methodCalls    gosec.CallList
	typedAddrCalls gosec.CallList
}

func (r *bindsToAllNetworkInterfaces) Match(n ast.Node, c *gosec.Context) (*issue.Issue, error) {
	// net.ListenTCP, net.ListenUDP and net.ListenIP take a typed address; a
	// nil or unspecified IP in that address binds to all interfaces.
	if typedCall := r.typedAddrCalls.ContainsCallExpr(n, c); typedCall != nil {
		if len(typedCall.Args) > 1 && typedAddrBindsToAllInterfaces(typedCall.Args[1], c) {
			return c.NewIssue(n, r.ID(), r.What, r.Severity, r.Confidence), nil
		}
		return nil, nil
	}
	callExpr := r.calls.ContainsPkgCallExpr(n, c, false)
	if callExpr == nil {
		// (*net.ListenConfig).Listen and ListenPacket take the address as their third argument.
		if callExpr = r.methodCalls.ContainsCallExpr(n, c); callExpr != nil && len(callExpr.Args) > 2 && !isUnixNetwork(staticStringValues(callExpr.Args[1], c)) {
			for _, value := range addressValues(callExpr.Args[2], c) {
				if bindsToAllInterfaces(value.value, value.partial) {
					return c.NewIssue(n, r.ID(), r.What, r.Severity, r.Confidence), nil
				}
			}
		}
		return nil, nil
	}
	if len(callExpr.Args) > 1 && !isUnixNetwork(staticStringValues(callExpr.Args[0], c)) {
		for _, value := range addressValues(callExpr.Args[1], c) {
			if bindsToAllInterfaces(value.value, value.partial) {
				return c.NewIssue(n, r.ID(), r.What, r.Severity, r.Confidence), nil
			}
		}
	} else if len(callExpr.Args) > 0 {
		values := gosec.GetCallStringArgsValues(callExpr.Args[0], c)
		for _, value := range values {
			if bindsToAllInterfaces(value, false) {
				return c.NewIssue(n, r.ID(), r.What, r.Severity, r.Confidence), nil
			}
		}
	}
	return nil, nil
}

// typedAddrBindsToAllInterfaces reports whether the address argument of
// net.ListenTCP, net.ListenUDP or net.ListenIP leaves the IP unspecified, so
// the socket binds to all network interfaces. An address whose IP cannot be
// determined statically is not reported.
func typedAddrBindsToAllInterfaces(expr ast.Expr, c *gosec.Context) bool {
	switch e := ast.Unparen(expr).(type) {
	case *ast.Ident:
		if e.Name == "nil" {
			return true
		}
		if resolved := resolveIdentExpr(e, c); resolved != nil {
			return typedAddrBindsToAllInterfaces(resolved, c)
		}
	case *ast.UnaryExpr:
		if e.Op == token.AND {
			return typedAddrBindsToAllInterfaces(e.X, c)
		}
	case *ast.CompositeLit:
		if !isTypedAddrType(e.Type, c) {
			return false
		}
		for _, elt := range e.Elts {
			kv, ok := elt.(*ast.KeyValueExpr)
			if !ok {
				// A positional literal lists the IP first.
				return ipExprIsUnspecified(elt, c)
			}
			if key, ok := kv.Key.(*ast.Ident); ok && key.Name == "IP" {
				return ipExprIsUnspecified(kv.Value, c)
			}
		}
		// No IP field: the IP is nil.
		return true
	case *ast.CallExpr:
		if pkg, fn, err := gosec.GetCallInfo(e, c); err == nil && pkg == "net" &&
			(fn == "ResolveTCPAddr" || fn == "ResolveUDPAddr" || fn == "ResolveIPAddr") && len(e.Args) > 1 {
			for _, value := range addressValues(e.Args[1], c) {
				if bindsToAllInterfaces(value.value, value.partial) {
					return true
				}
			}
		}
	}
	return false
}

// ipExprIsUnspecified reports whether an IP expression is statically
// known to be the unspecified address: nil, net.IPv4zero, net.IPv6zero,
// net.ParseIP with an unspecified address, or an all-zero net.IP.
// A specific or unknown IP is not reported.
func ipExprIsUnspecified(expr ast.Expr, c *gosec.Context) bool {
	switch e := ast.Unparen(expr).(type) {
	case *ast.Ident:
		if e.Name == "nil" {
			return true
		}
		if resolved := resolveIdentExpr(e, c); resolved != nil {
			return ipExprIsUnspecified(resolved, c)
		}
	case *ast.SelectorExpr:
		if e.Sel.Name == "IPv4zero" || e.Sel.Name == "IPv6zero" {
			if obj := c.Info.Uses[e.Sel]; obj != nil && obj.Pkg() != nil {
				return obj.Pkg().Path() == "net"
			}
			if ident, ok := e.X.(*ast.Ident); ok {
				return ident.Name == "net"
			}
		}
	case *ast.CallExpr:
		if pkg, fn, err := gosec.GetCallInfo(e, c); err == nil && pkg == "net" && fn == "ParseIP" && len(e.Args) > 0 {
			for _, value := range staticStringValues(e.Args[0], c) {
				if ip := net.ParseIP(value.value); ip != nil && ip.IsUnspecified() {
					return true
				}
			}
			return false
		}
		if isIPType(e.Fun, c) && len(e.Args) == 1 {
			return ipExprIsUnspecified(e.Args[0], c)
		}
	case *ast.CompositeLit:
		if isIPType(e.Type, c) {
			for _, elt := range e.Elts {
				if kv, ok := elt.(*ast.KeyValueExpr); ok {
					elt = kv.Value
				}
				tv, ok := c.Info.Types[elt]
				if !ok || tv.Value == nil || constant.Sign(tv.Value) != 0 {
					return false
				}
			}
			return true
		}
	}
	return false
}

func isTypedAddrType(expr ast.Expr, c *gosec.Context) bool {
	if tv, ok := c.Info.Types[expr]; ok && tv.Type != nil {
		name := tv.Type.String()
		return name == "net.TCPAddr" || name == "net.UDPAddr" || name == "net.IPAddr"
	}
	sel, ok := ast.Unparen(expr).(*ast.SelectorExpr)
	return ok && (sel.Sel.Name == "TCPAddr" || sel.Sel.Name == "UDPAddr" || sel.Sel.Name == "IPAddr")
}

func isIPType(expr ast.Expr, c *gosec.Context) bool {
	if tv, ok := c.Info.Types[expr]; ok && tv.Type != nil {
		name := tv.Type.String()
		return name == "net.IP" || name == "[]byte"
	}
	sel, ok := ast.Unparen(expr).(*ast.SelectorExpr)
	return ok && sel.Sel.Name == "IP"
}

// resolveIdentExpr returns the expression a variable was assigned, or a
// nil identifier for a variable declared without a value. It returns nil
// for parameters and other variables whose value is not known here.
func resolveIdentExpr(ident *ast.Ident, c *gosec.Context) ast.Expr {
	if ident == nil || c == nil || c.Info == nil {
		return nil
	}
	obj := c.Info.Uses[ident]
	if obj == nil {
		obj = c.Info.Defs[ident]
	}
	if obj == nil {
		return nil
	}
	var found ast.Expr
	for _, file := range c.PkgFiles {
		ast.Inspect(file, func(n ast.Node) bool {
			switch node := n.(type) {
			case *ast.AssignStmt:
				if node.Pos() >= ident.Pos() {
					return true
				}
				for i, lhs := range node.Lhs {
					lhsIdent, ok := lhs.(*ast.Ident)
					if !ok {
						continue
					}
					if lhsIdent.Pos() == obj.Pos() || c.Info.Uses[lhsIdent] == obj || c.Info.Defs[lhsIdent] == obj {
						if i < len(node.Rhs) {
							found = node.Rhs[i]
						} else if len(node.Rhs) == 1 {
							found = node.Rhs[0]
						}
					}
				}
			case *ast.ValueSpec:
				for i, name := range node.Names {
					if name.Pos() == obj.Pos() || c.Info.Defs[name] == obj {
						if i < len(node.Values) {
							found = node.Values[i]
						} else if len(node.Values) == 1 {
							found = node.Values[0]
						}
					}
				}
			}
			return true
		})
	}
	return found
}

// bindsToAllInterfaces reports whether a listen address binds to all
// network interfaces. A partial address is the leading operand of a string
// concatenation, so an empty partial address says nothing about the host
// that follows it.
func bindsToAllInterfaces(address string, partial bool) bool {
	if address == "" {
		// An empty address leaves the host unspecified and binds to all
		// interfaces on IP networks.
		return !partial
	}
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		// The address may be a host without a port, such as "0.0.0.0" or
		// "[::]", or the leading operand of a concatenation such as "[::]".
		host = strings.TrimSuffix(strings.TrimPrefix(address, "["), "]")
	}
	if host == "" {
		return true
	}
	// Strip an IPv6 zone, if present, before parsing the address.
	if zone := strings.Index(host, "%"); zone >= 0 {
		host = host[:zone]
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsUnspecified()
}

// isUnixNetwork reports whether every statically known value of a network
// argument names a Unix domain socket network, for which the address is a
// filesystem path rather than an IP address.
func isUnixNetwork(networks []staticStringValue) bool {
	if len(networks) == 0 {
		return false
	}
	for _, network := range networks {
		switch network.value {
		case "unix", "unixgram", "unixpacket":
		default:
			// A leading operand that already starts with "unix" can only be
			// completed to a Unix domain socket network name.
			if !network.partial || !strings.HasPrefix(network.value, "unix") {
				return false
			}
		}
	}
	return true
}

// staticStringValue is a statically known string value. A partial value
// is the leading operand of a string concatenation whose remaining
// operands are not statically known.
type staticStringValue struct {
	value   string
	partial bool
}

// staticStringValues resolves the statically known string values of an
// expression. It handles constant expressions, identifiers with known
// assigned values, parenthesized expressions, and string concatenations
// where only the leading operand is known (e.g. "0.0.0.0:" + port).
func staticStringValues(expr ast.Expr, c *gosec.Context) []staticStringValue {
	if tv, ok := c.Info.Types[expr]; ok && tv.Value != nil && tv.Value.Kind() == constant.String {
		return []staticStringValue{{value: constant.StringVal(tv.Value)}}
	}
	switch e := expr.(type) {
	case *ast.Ident:
		values := gosec.GetIdentStringValues(e)
		result := make([]staticStringValue, 0, len(values))
		for _, value := range values {
			result = append(result, staticStringValue{value: value})
		}
		return result
	case *ast.ParenExpr:
		return staticStringValues(e.X, c)
	case *ast.BinaryExpr:
		if e.Op == token.ADD {
			values := staticStringValues(e.X, c)
			for i := range values {
				values[i].partial = true
			}
			return values
		}
	}
	return nil
}

// addressValues resolves the statically known values of a listen address. In
// addition to staticStringValues, it handles net.JoinHostPort calls with a known
// host, passed directly or through a variable. The port does not matter.
func addressValues(expr ast.Expr, c *gosec.Context) []staticStringValue {
	addr := ast.Unparen(expr)
	if ident, ok := addr.(*ast.Ident); ok {
		addr = resolveIdentExpr(ident, c)
	}
	call, ok := addr.(*ast.CallExpr)
	if !ok || len(call.Args) != 2 {
		return staticStringValues(expr, c)
	}
	if pkg, fn, err := gosec.GetCallInfo(call, c); err != nil || pkg != "net" || fn != "JoinHostPort" {
		return staticStringValues(expr, c)
	}
	var values []staticStringValue
	for _, host := range staticStringValues(call.Args[0], c) {
		if !host.partial {
			values = append(values, staticStringValue{value: net.JoinHostPort(host.value, "0")})
		}
	}
	return values
}

// NewBindsToAllNetworkInterfaces detects socket connections that are setup to
// listen on all network interfaces.
func NewBindsToAllNetworkInterfaces(id string, _ gosec.Config) (gosec.Rule, []ast.Node) {
	rule := &bindsToAllNetworkInterfaces{
		callListRule:   newCallListRule(id, "Binds to all network interfaces", issue.Medium, issue.High),
		methodCalls:    gosec.NewCallList(),
		typedAddrCalls: gosec.NewCallList(),
	}
	rule.Add("net", "Listen").Add("net", "ListenPacket").Add("crypto/tls", "Listen")
	rule.methodCalls.AddAll("*net.ListenConfig", "Listen", "ListenPacket")
	rule.methodCalls.AddAll("net.ListenConfig", "Listen", "ListenPacket")
	rule.typedAddrCalls.AddAll("net", "ListenTCP", "ListenUDP", "ListenIP")
	return rule, []ast.Node{(*ast.CallExpr)(nil)}
}
