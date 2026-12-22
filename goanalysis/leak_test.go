package goanalysis_test

import (
	"testing"

	"github.com/securego/gosec/v2/internal/testutil"
)

// TestMain fails the package if tests leave goroutines running.
func TestMain(m *testing.M) {
	testutil.VerifyTestMain(m)
}
