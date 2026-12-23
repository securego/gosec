package autofix

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/anthropics/anthropic-sdk-go/v2"
	"github.com/anthropics/anthropic-sdk-go/v2/option"
)

const (
	ModelClaudeOpus4_7   = anthropic.ModelClaudeOpus4_7
	ModelClaudeOpus4_6   = anthropic.ModelClaudeOpus4_6
	ModelClaudeSonnet4_6 = anthropic.ModelClaudeSonnet4_6
)

var _ GenAIClient = (*claudeWrapper)(nil)

type claudeWrapper struct {
	client anthropic.Client
	model  anthropic.Model
}

func NewClaudeClient(model, apiKey string) (GenAIClient, error) {
	return newClaudeClient(model, apiKey, "", false)
}

func newClaudeClient(model, apiKey, baseURL string, skipSSL bool) (GenAIClient, error) {
	var options []option.RequestOption

	if apiKey != "" {
		options = append(options, option.WithAPIKey(apiKey))
	}

	// An empty base URL keeps the SDK default, including ANTHROPIC_BASE_URL.
	if baseURL != "" {
		options = append(options, option.WithBaseURL(baseURL))
	}

	if skipSSL {
		options = append(options, option.WithHTTPClient(insecureHTTPClient()))
	}

	anthropicModel := parseAnthropicModel(model)

	return &claudeWrapper{
		client: anthropic.NewClient(options...),
		model:  anthropicModel,
	}, nil
}

func (c *claudeWrapper) GenerateSolution(ctx context.Context, prompt string) (string, error) {
	resp, err := c.client.Messages.New(ctx, anthropic.MessageNewParams{
		Model:     c.model,
		MaxTokens: 1024,
		Messages: []anthropic.MessageParam{
			anthropic.NewUserMessage(anthropic.NewTextBlock(prompt)),
		},
	})
	if err != nil {
		return "", fmt.Errorf("generating autofix: %w", err)
	}

	if resp == nil || len(resp.Content) == 0 {
		return "", errors.New("no autofix returned by claude")
	}

	// The answer is the first text block: a thinking block can come before it
	// and has no text of its own.
	for _, block := range resp.Content {
		if block.Type == "text" && block.Text != "" {
			return block.Text, nil
		}
	}

	return "", errors.New("nothing found in the first autofix returned by claude")
}

func parseAnthropicModel(model string) anthropic.Model {
	switch model {
	case "claude-opus-4-7":
		return anthropic.ModelClaudeOpus4_7
	case "claude-sonnet-4-6", "claude-sonnet", "claude": // Default
		return anthropic.ModelClaudeSonnet4_6
	case "claude-opus-4-6", "claude-opus":
		return anthropic.ModelClaudeOpus4_6
	}

	// Pass any other claude-* model ID through to the API instead of silently
	// replacing it with the default model. Model is a string alias, so a
	// conversion is rejected by unconvert.
	if strings.HasPrefix(model, "claude-") {
		return model
	}

	return anthropic.ModelClaudeSonnet4_6
}
