// Package testutil provides shared testing helpers.
package testutil

import (
	"testing"

	"go.uber.org/goleak"
)

// VerifyTestMain runs the package tests and fails if they leak goroutines.
// Package-specific options are applied after the project defaults.
func VerifyTestMain(m *testing.M, opts ...goleak.Option) {
	// Snapshot after all package initializers have run, but before m.Run.
	defaults := []goleak.Option{goleak.IgnoreCurrent()}
	goleak.VerifyTestMain(m, append(defaults, opts...)...)
}
