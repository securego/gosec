// Package autofix generates suggested fixes for security findings using AI providers.
package autofix

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/securego/gosec/v2/issue"
)

const (
	AIProviderFlagHelp = `AI API provider to generate auto fixes to issues. Valid options are:
	- atlas (Atlas Cloud default), atlas-deepseek-v4-flash, atlas-qwen3-coder-next, atlas-kimi-k2.6, atlas:<model-id>;
- aiapi-network (AI API at aiapi.network, default deepseek-v4.1-flash), aiapi-network/<model>, aiapi-network:<model>;
- gemini-3.1-pro-preview (gemini, default), gemini-2.5-pro, gemini-2.5-flash, gemini-2.5-flash-lite;
- claude-sonnet-4-6 (claude, default), claude-opus-4-7, claude-opus-4-6, claude-sonnet-4-5, claude-opus-4-5, claude-haiku-4-5;
- gpt-5.4 (openai, default), gpt-5.4-mini, gpt-5.4-nano;
- litellm (first model the proxy lists), litellm/<model>, litellm:<model> (LiteLLM proxy, ai-base-url defaults to http://localhost:4000)`

	AIPrompt = `Provide a brief explanation and a solution to fix this security issue
  in Go programming language: %q.
  Answer in markdown format and keep the response limited to 200 words.`

	timeout = 30 * time.Second
)

type GenAIClient interface {
	GenerateSolution(ctx context.Context, prompt string) (string, error)
}

// insecureHTTPClient returns a client which skips certificate verification.
// It clones the default transport so proxy settings and timeouts are preserved.
func insecureHTTPClient() *http.Client {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.TLSClientConfig = &tls.Config{
		InsecureSkipVerify: true, // #nosec G402
	}
	return &http.Client{Transport: transport}
}

// GenerateSolution generates a solution for the given issues using the specified AI provider
func GenerateSolution(model, aiAPIKey, baseURL string, skipSSL bool, issues []*issue.Issue) (err error) {
	var client GenAIClient

	switch {
	// Before the claude and gemini prefixes: a proxy alias can carry those names.
	case isLiteLLMModel(model):
		config := liteLLMConfig{
			Model:   model,
			APIKey:  aiAPIKey,
			BaseURL: baseURL,
			SkipSSL: skipSSL,
		}
		client, err = newLiteLLMClient(context.Background(), config)
	case model == "atlas" || strings.HasPrefix(model, "atlas-") || strings.HasPrefix(model, "atlas/") || strings.HasPrefix(model, "atlas:"):
		config := atlasConfig{
			Model:   model,
			APIKey:  aiAPIKey,
			BaseURL: baseURL,
			SkipSSL: skipSSL,
		}
		client, err = newAtlasClient(config)
	case isAIAPINetworkModel(model):
		config := aiAPINetworkConfig{
			Model:   model,
			APIKey:  aiAPIKey,
			BaseURL: baseURL,
			SkipSSL: skipSSL,
		}
		client, err = newAIAPINetworkClient(config)
	case strings.HasPrefix(model, "claude"):
		client, err = newClaudeClient(model, aiAPIKey, baseURL, skipSSL)
	case strings.HasPrefix(model, "gemini"):
		client, err = newGeminiClient(model, aiAPIKey, baseURL, skipSSL)
	case strings.HasPrefix(model, "gpt"):
		config := OpenAIConfig{
			Model:   model,
			APIKey:  aiAPIKey,
			BaseURL: baseURL,
			SkipSSL: skipSSL,
		}
		client, err = NewOpenAIClient(config)
	default:
		// Default to OpenAI-compatible API for custom models
		config := OpenAIConfig{
			Model:   model,
			APIKey:  aiAPIKey,
			BaseURL: baseURL,
			SkipSSL: skipSSL,
		}
		client, err = NewOpenAIClient(config)
	}

	if err != nil {
		return fmt.Errorf("initializing AI client: %w", err)
	}

	return generateSolution(client, issues)
}

func generateSolution(client GenAIClient, issues []*issue.Issue) error {
	cachedAutofix := make(map[string]string)
	for _, issue := range issues {
		if val, ok := cachedAutofix[issue.What]; ok {
			issue.Autofix = val
			continue
		}

		prompt := fmt.Sprintf(AIPrompt, issue.What)
		resp, err := generateWithTimeout(client, prompt)
		if err != nil {
			return fmt.Errorf("generating autofix with AI provider: %w", err)
		}

		if resp == "" {
			return errors.New("no autofix returned by AI provider")
		}

		issue.Autofix = resp
		cachedAutofix[issue.What] = issue.Autofix
	}
	return nil
}

// generateWithTimeout gives every request its own timeout. A single deadline for
// the whole loop would expire after the first few issues and leave the rest
// without an autofix.
func generateWithTimeout(client GenAIClient, prompt string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	return client.GenerateSolution(ctx, prompt)
}
