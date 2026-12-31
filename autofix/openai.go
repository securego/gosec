package autofix

import (
	"context"
	"errors"
	"fmt"

	"github.com/openai/openai-go/v4"
	"github.com/openai/openai-go/v4/option"
)

const (
	ModelGPT5_4                           = openai.ChatModelGPT5_4
	ModelGPT5_4Mini                       = openai.ChatModelGPT5_4Mini
	ModelGPT5_4Nano      openai.ChatModel = "gpt-5.4-nano"
	DefaultOpenAIBaseURL                  = "https://api.openai.com/v1"
)

var _ GenAIClient = (*openaiWrapper)(nil)

type OpenAIConfig struct {
	Model       string
	APIKey      string `json:"-"`
	BaseURL     string
	MaxTokens   int
	Temperature float64
	SkipSSL     bool
	// IgnoreEnv keeps the OPENAI_* variables, which the SDK reads by itself,
	// out of requests to another provider.
	IgnoreEnv bool
}

type openaiWrapper struct {
	client      openai.Client
	model       openai.ChatModel
	maxTokens   int
	temperature float64
}

func NewOpenAIClient(config OpenAIConfig) (GenAIClient, error) {
	var options []option.RequestOption

	if config.APIKey != "" {
		options = append(options, option.WithAPIKey(config.APIKey))
	}

	// Support custom base URL (for OpenAI-compatible APIs)
	if config.BaseURL != "" {
		options = append(options, option.WithBaseURL(config.BaseURL))
	}

	// Support skip SSL verification
	if config.SkipSSL {
		options = append(options, option.WithHTTPClient(insecureHTTPClient()))
	}

	openaiModel := parseOpenAIModel(config.Model)

	// Set default values
	maxTokens := config.MaxTokens
	if maxTokens == 0 {
		maxTokens = 1024
	}

	temperature := config.Temperature
	if temperature == 0 {
		temperature = 0.7
	}

	client := openai.NewClient(options...)
	if config.IgnoreEnv {
		client = openai.Client{Chat: openai.NewChatService(options...)}
	}

	return &openaiWrapper{
		client:      client,
		model:       openaiModel,
		maxTokens:   maxTokens,
		temperature: temperature,
	}, nil
}

func (o *openaiWrapper) GenerateSolution(ctx context.Context, prompt string) (string, error) {
	params := openai.ChatCompletionNewParams{
		Model: o.model,
		Messages: []openai.ChatCompletionMessageParamUnion{
			openai.UserMessage(prompt),
		},
	}

	// Set optional parameters if available
	// Using WithMaxTokens and WithTemperature methods if they exist in v3
	resp, err := o.client.Chat.Completions.New(ctx, params)
	if err != nil {
		return "", fmt.Errorf("generating autofix: %w", err)
	}

	if resp == nil || len(resp.Choices) == 0 {
		return "", errors.New("no autofix returned by openai")
	}

	content := resp.Choices[0].Message.Content
	if content == "" {
		return "", errors.New("nothing found in the first autofix returned by openai")
	}

	return content, nil
}

func parseOpenAIModel(model string) openai.ChatModel {
	switch model {
	case "openai", "gpt-5.4":
		return openai.ChatModelGPT5_4
	case "gpt-5.4-mini":
		return openai.ChatModelGPT5_4Mini
	case "gpt-5.4-nano":
		return ModelGPT5_4Nano
	default:
		return model
	}
}
