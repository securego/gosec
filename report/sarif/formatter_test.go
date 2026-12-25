package sarif

import (
	"errors"
	"strconv"
	"testing"

	"github.com/securego/gosec/v2/issue"
)

func TestParseSarifRegion(t *testing.T) {
	region, err := parseSarifRegion(&issue.Issue{Line: "10-12-extra", Col: "1"})
	if err != nil {
		t.Fatal(err)
	}
	if region.StartLine != 10 || region.EndLine != 12 {
		t.Errorf("got lines %d-%d, want 10-12", region.StartLine, region.EndLine)
	}

	for line, invalid := range map[string]string{"10-": "", "10--12": "", "10-bad-extra": "bad", "bad-12": "bad"} {
		_, err := parseSarifRegion(&issue.Issue{Line: line, Col: "1"})
		var numErr *strconv.NumError
		if !errors.As(err, &numErr) || numErr.Num != invalid {
			t.Errorf("line %q: got %v, want conversion error for %q", line, err, invalid)
		}
	}
}
