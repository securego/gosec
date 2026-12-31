package autofix

import (
	"errors"
	"strings"
)

const (
	aiAPINetworkProvider       = "aiapi-network"
	modelAIAPINetworkDefault   = "deepseek-v4.1-flash"
	defaultAIAPINetworkBaseURL = "https://api.aiapi.network/v1"
)

type aiAPINetworkConfig struct {
	Model   string
	APIKey  string `json:"-"`
	BaseURL string
	SkipSSL bool
}

func isAIAPINetworkModel(model string) bool {
	return model == aiAPINetworkProvider ||
		strings.HasPrefix(model, aiAPINetworkProvider+"/") ||
		strings.HasPrefix(model, aiAPINetworkProvider+":")
}

func newAIAPINetworkClient(config aiAPINetworkConfig) (GenAIClient, error) {
	if config.APIKey == "" {
		return nil, errors.New("aiapi-network needs an API key: set GOSEC_AI_API_KEY or ai-api-key")
	}

	baseURL := config.BaseURL
	if baseURL == "" {
		baseURL = defaultAIAPINetworkBaseURL
	}

	return NewOpenAIClient(OpenAIConfig{
		Model:     parseAIAPINetworkModel(config.Model),
		APIKey:    config.APIKey,
		BaseURL:   baseURL,
		SkipSSL:   config.SkipSSL,
		IgnoreEnv: true,
	})
}

// parseAIAPINetworkModel returns the model ID from aiapi-network/<model> or
// aiapi-network:<model>, and the default model when none is given.
func parseAIAPINetworkModel(model string) string {
	for _, prefix := range []string{aiAPINetworkProvider + "/", aiAPINetworkProvider + ":"} {
		if after, ok := strings.CutPrefix(model, prefix); ok && after != "" {
			return after
		}
	}
	return modelAIAPINetworkDefault
}
