package text

import "testing"

func TestParseLine(t *testing.T) {
	for _, tc := range []struct {
		line       string
		start, end int
	}{
		{"10", 10, 10},
		{"10-12-extra", 10, 12},
		{"10-", -1, -1},
		{"10--12", -1, -1},
		{"bad-12", -1, -1},
	} {
		if start, end := parseLine(tc.line); start != tc.start || end != tc.end {
			t.Errorf("parseLine(%q) = (%d, %d), want (%d, %d)", tc.line, start, end, tc.start, tc.end)
		}
	}
}
