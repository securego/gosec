package issue

import (
	"testing"
)

func TestAllRuleToCWEEntriesExist(t *testing.T) {
	for ruleID, cweID := range ruleToCWE {
		w := GetCweByRule(ruleID)
		if w == nil {
			t.Errorf("rule %s maps to CWE-%s, but cwe.Get(%q) returned nil", ruleID, cweID, cweID)
			continue
		}
		if w.ID != cweID {
			t.Errorf("rule %s mapped to CWE-%s, got weakness ID %q", ruleID, cweID, w.ID)
		}
		if w.Name == "" || w.Description == "" {
			t.Errorf("rule %s (CWE-%s) has empty Name or Description", ruleID, cweID)
		}
	}
}

func TestRuleToCWEUsesMappableEntries(t *testing.T) {
	// MITRE marks these entries as prohibited for mapping: CWE-377 was
	// deprecated in CWE 5.0 and CWE-310 is a grouping, not a weakness.
	prohibited := map[string]bool{"310": true, "377": true}
	for ruleID, cweID := range ruleToCWE {
		if prohibited[cweID] {
			t.Errorf("rule %s maps to CWE-%s, which must not be used for mapping", ruleID, cweID)
		}
	}
	for ruleID, want := range map[string]string{"G303": "379", "G403": "326"} {
		if got := ruleToCWE[ruleID]; got != want {
			t.Errorf("rule %s maps to CWE-%s, want CWE-%s", ruleID, got, want)
		}
	}
}
