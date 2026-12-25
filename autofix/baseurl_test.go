package autofix

import (
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/securego/gosec/v2/issue"
)

func TestGenerateSolutionUsesBaseURLAndSkipSSL(t *testing.T) {
	tests := []struct {
		model  string
		envVar string
		reply  string
	}{
		{
			model:  "claude",
			envVar: "ANTHROPIC_BASE_URL",
			reply:  `{"type":"message","role":"assistant","content":[{"type":"text","text":"from the gateway"}]}`,
		},
		{
			model:  "gemini",
			envVar: "GOOGLE_GEMINI_BASE_URL",
			reply:  `{"candidates":[{"content":{"role":"model","parts":[{"text":"from the gateway"}]}}]}`,
		},
	}

	for _, tt := range tests {
		t.Run(tt.model, func(t *testing.T) {
			handler := func(reply string) http.HandlerFunc {
				return func(w http.ResponseWriter, _ *http.Request) {
					w.Header().Set("Content-Type", "application/json")
					_, _ = io.WriteString(w, reply)
				}
			}

			// Stands in for the endpoint used without -ai-base-url, so that
			// the test never reaches the public API.
			other := httptest.NewServer(handler(`{}`))
			defer other.Close()
			t.Setenv(tt.envVar, other.URL)

			// Self-signed certificate: needs -ai-skip-ssl.
			gateway := httptest.NewTLSServer(handler(tt.reply))
			defer gateway.Close()

			issues := []*issue.Issue{{What: "weak random number generator"}}
			err := GenerateSolution(tt.model, "test-key", gateway.URL, true, issues)

			require.NoError(t, err)
			assert.Equal(t, "from the gateway", issues[0].Autofix)
		})
	}
}
