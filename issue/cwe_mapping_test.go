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
