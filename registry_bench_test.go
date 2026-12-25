package gosec_test

import (
	"testing"

	"github.com/securego/gosec/v2/analyzers"
	"github.com/securego/gosec/v2/rules"
)

func BenchmarkDefaultRegistries(b *testing.B) {
	b.ReportAllocs()
	for b.Loop() {
		rules.Generate(false).RulesInfo()
		analyzers.Generate(false).AnalyzersInfo()
	}
}
