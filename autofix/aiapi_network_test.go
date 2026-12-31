package autofix

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/securego/gosec/v2/issue"
)

func TestParseAIAPINetworkModel(t *testing.T) {
	tests := []struct {
		name     string
		input    string
		expected string
	}{
		{name: "provider name", input: "aiapi-network", expected: modelAIAPINetworkDefault},
		{name: "slash syntax", input: "aiapi-network/glm-5.3-flash", expected: "glm-5.3-flash"},
		{name: "colon syntax", input: "aiapi-network:gpt-6.1-terra", expected: "gpt-6.1-terra"},
		{name: "empty model", input: "aiapi-network/", expected: modelAIAPINetworkDefault},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.True(t, isAIAPINetworkModel(tt.input))
			assert.Equal(t, tt.expected, parseAIAPINetworkModel(tt.input))
		})
	}

	assert.False(t, isAIAPINetworkModel("aiapi-networks"))
	assert.False(t, isAIAPINetworkModel("custom-model"))
}

func TestNewAIAPINetworkClient_RequiresKey(t *testing.T) {
	t.Setenv("OPENAI_API_KEY", "openai-key")

	_, err := newAIAPINetworkClient(aiAPINetworkConfig{Model: "aiapi-network"})
	require.ErrorContains(t, err, "GOSEC_AI_API_KEY")
}

func TestGenerateSolution_AIAPINetwork(t *testing.T) {
	t.Setenv("OPENAI_API_KEY", "openai-key")
	t.Setenv("OPENAI_ORG_ID", "openai-org")
	t.Setenv("OPENAI_PROJECT_ID", "openai-project")
	t.Setenv("OPENAI_CUSTOM_HEADERS", "X-Other-Service: other-secret")

	var gotPath, gotAuth, gotModel string
	var gotHeader http.Header
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Model string `json:"model"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		gotPath, gotAuth, gotModel = r.URL.Path, r.Header.Get("Authorization"), body.Model
		gotHeader = r.Header.Clone()
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"choices":[{"index":0,"message":{"role":"assistant","content":"use crypto/rand"}}]}`))
	}))
	defer server.Close()

	issues := []*issue.Issue{{What: "Use of weak random number generator"}}
	err := GenerateSolution("aiapi-network/glm-5.3-flash", "test-key", server.URL+"/v1", true, issues)

	require.NoError(t, err)
	assert.Equal(t, "use crypto/rand", issues[0].Autofix)
	assert.Equal(t, "/v1/chat/completions", gotPath)
	assert.Equal(t, "Bearer test-key", gotAuth)
	assert.Equal(t, "glm-5.3-flash", gotModel)
	assert.Empty(t, gotHeader.Get("OpenAI-Organization"))
	assert.Empty(t, gotHeader.Get("OpenAI-Project"))
	assert.Empty(t, gotHeader.Get("X-Other-Service"))
}
