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
	methodCalls gosec.CallList
}

func (r *bindsToAllNetworkInterfaces) Match(n ast.Node, c *gosec.Context) (*issue.Issue, error) {
	callExpr := r.calls.ContainsPkgCallExpr(n, c, false)
	if callExpr == nil {
		// (*net.ListenConfig).Listen and ListenPacket take the address as their third argument.
		if callExpr = r.methodCalls.ContainsCallExpr(n, c); callExpr != nil && len(callExpr.Args) > 2 && !isUnixNetwork(staticStringValues(callExpr.Args[1], c)) {
			for _, value := range staticStringValues(callExpr.Args[2], c) {
				if bindsToAllInterfaces(value.value, value.partial) {
					return c.NewIssue(n, r.ID(), r.What, r.Severity, r.Confidence), nil
				}
			}
		}
		return nil, nil
	}
	if len(callExpr.Args) > 1 && !isUnixNetwork(staticStringValues(callExpr.Args[0], c)) {
		for _, value := range staticStringValues(callExpr.Args[1], c) {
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

// NewBindsToAllNetworkInterfaces detects socket connections that are setup to
// listen on all network interfaces.
func NewBindsToAllNetworkInterfaces(id string, _ gosec.Config) (gosec.Rule, []ast.Node) {
	rule := &bindsToAllNetworkInterfaces{
		callListRule: newCallListRule(id, "Binds to all network interfaces", issue.Medium, issue.High),
		methodCalls:  gosec.NewCallList(),
	}
	rule.Add("net", "Listen").Add("net", "ListenPacket").Add("crypto/tls", "Listen")
	rule.methodCalls.AddAll("*net.ListenConfig", "Listen", "ListenPacket")
	rule.methodCalls.AddAll("net.ListenConfig", "Listen", "ListenPacket")
	return rule, []ast.Node{(*ast.CallExpr)(nil)}
}
