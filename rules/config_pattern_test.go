package rules

import (
	"testing"

	"github.com/securego/gosec/v2"
)

func TestRuleConfigPattern_InvalidRegexAndType(t *testing.T) {
	t.Run("G101 invalid regex falls back to default", func(t *testing.T) {
		conf := gosec.NewConfig()
		conf["G101"] = map[string]interface{}{
			"pattern": "[invalid",
		}
		rule, nodes := NewHardcodedCredentials("G101", conf)
		if rule == nil || len(nodes) == 0 {
			t.Fatal("expected non-nil rule and nodes")
		}
		cred, ok := rule.(*credentials)
		if !ok || cred.pattern == nil {
			t.Fatal("expected *credentials with compiled default pattern")
		}
		if !cred.pattern.MatchString("password") {
			t.Errorf("expected fallback default pattern to match 'password', got %q", cred.pattern.String())
		}
	})

	t.Run("G101 non-map config falls back to default", func(t *testing.T) {
		conf := gosec.NewConfig()
		conf["G101"] = "not-a-map"
		rule, nodes := NewHardcodedCredentials("G101", conf)
		if rule == nil || len(nodes) == 0 {
			t.Fatal("expected non-nil rule and nodes")
		}
		cred, ok := rule.(*credentials)
		if !ok || cred.pattern == nil {
			t.Fatal("expected *credentials with compiled default pattern")
		}
	})

	t.Run("G101 valid custom regex is used", func(t *testing.T) {
		conf := gosec.NewConfig()
		conf["G101"] = map[string]interface{}{
			"pattern": "custom_secret_[0-9]+",
		}
		rule, _ := NewHardcodedCredentials("G101", conf)
		cred := rule.(*credentials)
		if !cred.pattern.MatchString("custom_secret_42") {
			t.Errorf("expected custom pattern to match 'custom_secret_42'")
		}
	})

	t.Run("G111 invalid regex falls back to default", func(t *testing.T) {
		conf := gosec.NewConfig()
		conf["G111"] = map[string]interface{}{
			"pattern": "[invalid",
		}
		rule, nodes := NewDirectoryTraversal("G111", conf)
		if rule == nil || len(nodes) == 0 {
			t.Fatal("expected non-nil rule and nodes")
		}
		trav, ok := rule.(*traversal)
		if !ok || trav.pattern == nil {
			t.Fatal("expected *traversal with compiled default pattern")
		}
		if !trav.pattern.MatchString(`http.Dir("/")`) {
			t.Errorf("expected fallback default pattern to match http.Dir(\"/\"), got %q", trav.pattern.String())
		}
	})

	t.Run("G111 non-map config falls back to default", func(t *testing.T) {
		conf := gosec.NewConfig()
		conf["G111"] = "not-a-map"
		rule, nodes := NewDirectoryTraversal("G111", conf)
		if rule == nil || len(nodes) == 0 {
			t.Fatal("expected non-nil rule and nodes")
		}
		trav, ok := rule.(*traversal)
		if !ok || trav.pattern == nil {
			t.Fatal("expected *traversal with compiled default pattern")
		}
	})

	t.Run("G111 valid custom regex is used", func(t *testing.T) {
		conf := gosec.NewConfig()
		conf["G111"] = map[string]interface{}{
			"pattern": `custom\.Dir\("/"\)`,
		}
		rule, _ := NewDirectoryTraversal("G111", conf)
		trav := rule.(*traversal)
		if !trav.pattern.MatchString(`custom.Dir("/")`) {
			t.Errorf("expected custom pattern to match custom.Dir(\"/\")")
		}
	})

	t.Run("G117 invalid regex falls back to default", func(t *testing.T) {
		conf := gosec.NewConfig()
		conf["G117"] = map[string]interface{}{
			"pattern": "[invalid",
		}
		rule, nodes := NewSecretSerialization("G117", conf)
		if rule == nil || len(nodes) == 0 {
			t.Fatal("expected non-nil rule and nodes")
		}
		sec, ok := rule.(*secretSerialization)
		if !ok || sec.pattern == nil {
			t.Fatal("expected *secretSerialization with compiled default pattern")
		}
		if !sec.pattern.MatchString("Password") {
			t.Errorf("expected fallback default pattern to match 'Password', got %q", sec.pattern.String())
		}
	})

	t.Run("G117 non-map config falls back to default", func(t *testing.T) {
		conf := gosec.NewConfig()
		conf["G117"] = "not-a-map"
		rule, nodes := NewSecretSerialization("G117", conf)
		if rule == nil || len(nodes) == 0 {
			t.Fatal("expected non-nil rule and nodes")
		}
		sec, ok := rule.(*secretSerialization)
		if !ok || sec.pattern == nil {
			t.Fatal("expected *secretSerialization with compiled default pattern")
		}
	})

	t.Run("G117 valid custom regex is used", func(t *testing.T) {
		conf := gosec.NewConfig()
		conf["G117"] = map[string]interface{}{
			"pattern": `(?i)^my_secret_field$`,
		}
		rule, _ := NewSecretSerialization("G117", conf)
		sec := rule.(*secretSerialization)
		if !sec.pattern.MatchString("MY_SECRET_FIELD") {
			t.Errorf("expected custom pattern to match 'MY_SECRET_FIELD'")
		}
	})
}
