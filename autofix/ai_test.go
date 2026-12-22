package autofix

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/anthropics/anthropic-sdk-go/v2"
	"github.com/anthropics/anthropic-sdk-go/v2/option"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
	"google.golang.org/genai"

	"github.com/securego/gosec/v2/issue"
)

// MockGenAIClient is a mock of the GenAIClient interface
type MockGenAIClient struct {
	mock.Mock
}

func (m *MockGenAIClient) GenerateSolution(ctx context.Context, prompt string) (string, error) {
	args := m.Called(ctx, prompt)
	return args.String(0), args.Error(1)
}

func TestGenerateSolutionByGemini_Success(t *testing.T) {
	// Arrange
	issues := []*issue.Issue{
		{What: "Example issue 1"},
	}

	mockClient := new(MockGenAIClient)
	mockClient.On("GenerateSolution", mock.Anything, mock.Anything).Return("Autofix for issue 1", nil).Once()

	// Act
	err := generateSolution(mockClient, issues)

	// Assert
	require.NoError(t, err)
	assert.Equal(t, []*issue.Issue{{What: "Example issue 1", Autofix: "Autofix for issue 1"}}, issues)
	mock.AssertExpectationsForObjects(t, mockClient)
}

func TestGenerateSolutionByGemini_NoCandidates(t *testing.T) {
	// Arrange
	issues := []*issue.Issue{
		{What: "Example issue 2"},
	}

	mockClient := new(MockGenAIClient)
	mockClient.On("GenerateSolution", mock.Anything, mock.Anything).Return("", nil).Once()

	// Act
	err := generateSolution(mockClient, issues)

	// Assert
	require.EqualError(t, err, "no autofix returned by AI provider")
	mock.AssertExpectationsForObjects(t, mockClient)
}

func TestGenerateSolutionByGemini_APIError(t *testing.T) {
	// Arrange
	issues := []*issue.Issue{
		{What: "Example issue 3"},
	}

	mockClient := new(MockGenAIClient)
	mockClient.On("GenerateSolution", mock.Anything, mock.Anything).Return("", errors.New("API error")).Once()

	// Act
	err := generateSolution(mockClient, issues)

	// Assert
	require.EqualError(t, err, "generating autofix with AI provider: API error")
	mock.AssertExpectationsForObjects(t, mockClient)
}

func rejectingProvider(t *testing.T) string {
	t.Helper()
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
	}))
	t.Cleanup(server.Close)
	return server.URL
}

func TestGenerateSolution_UnsupportedProvider(t *testing.T) {
	// Custom models fall back to the OpenAI-compatible endpoint.
	issues := []*issue.Issue{{What: "Example issue 4"}}
	err := GenerateSolution("custom-model", "test-key", rejectingProvider(t), true, issues)
	require.ErrorContains(t, err, "401")
}

func TestGenerateSolution_CachesSameIssue(t *testing.T) {
	// Arrange
	issues := []*issue.Issue{
		{What: "SQL injection vulnerability"},
		{What: "SQL injection vulnerability"}, // Same issue
		{What: "XSS vulnerability"},
	}

	mockClient := new(MockGenAIClient)
	// Should only be called twice, not three times (cache hit on second SQL injection)
	mockClient.On("GenerateSolution", mock.Anything, mock.MatchedBy(func(prompt string) bool {
		return prompt == "Provide a brief explanation and a solution to fix this security issue\n  in Go programming language: \"SQL injection vulnerability\".\n  Answer in markdown format and keep the response limited to 200 words."
	})).Return("Fix SQL injection", nil).Once()
	mockClient.On("GenerateSolution", mock.Anything, mock.MatchedBy(func(prompt string) bool {
		return prompt == "Provide a brief explanation and a solution to fix this security issue\n  in Go programming language: \"XSS vulnerability\".\n  Answer in markdown format and keep the response limited to 200 words."
	})).Return("Fix XSS", nil).Once()

	// Act
	err := generateSolution(mockClient, issues)

	// Assert
	require.NoError(t, err)
	assert.Equal(t, "Fix SQL injection", issues[0].Autofix)
	assert.Equal(t, "Fix SQL injection", issues[1].Autofix) // Cached value
	assert.Equal(t, "Fix XSS", issues[2].Autofix)
	mock.AssertExpectationsForObjects(t, mockClient)
}

func TestGenerateSolution_MultipleIssues(t *testing.T) {
	// Arrange
	issues := []*issue.Issue{
		{What: "Issue 1"},
		{What: "Issue 2"},
		{What: "Issue 3"},
	}

	mockClient := new(MockGenAIClient)
	mockClient.On("GenerateSolution", mock.Anything, mock.Anything).Return("Fix 1", nil).Once()
	mockClient.On("GenerateSolution", mock.Anything, mock.Anything).Return("Fix 2", nil).Once()
	mockClient.On("GenerateSolution", mock.Anything, mock.Anything).Return("Fix 3", nil).Once()

	// Act
	err := generateSolution(mockClient, issues)

	// Assert
	require.NoError(t, err)
	assert.Equal(t, "Fix 1", issues[0].Autofix)
	assert.Equal(t, "Fix 2", issues[1].Autofix)
	assert.Equal(t, "Fix 3", issues[2].Autofix)
	mock.AssertExpectationsForObjects(t, mockClient)
}

func TestGenerateSolution_EmptyIssues(t *testing.T) {
	// Arrange
	issues := []*issue.Issue{}
	mockClient := new(MockGenAIClient)

	// Act
	err := generateSolution(mockClient, issues)

	// Assert
	require.NoError(t, err)
	mock.AssertExpectationsForObjects(t, mockClient)
}

type rejectingTransport struct{}

func (rejectingTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.Body != nil {
		_ = req.Body.Close()
	}
	return &http.Response{
		StatusCode: http.StatusUnauthorized,
		Status:     "401 Unauthorized",
		Header:     http.Header{"Content-Type": {"application/json"}},
		Body:       io.NopCloser(strings.NewReader("{\"error\":{\"code\":401,\"message\":\"unauthorized\"}}")),
		Request:    req,
	}, nil
}

func TestGenerateSolution_ClaudeProvider(t *testing.T) {
	client := &claudeWrapper{
		client: anthropic.NewClient(
			option.WithAPIKey("test-key"),
			option.WithHTTPClient(&http.Client{Transport: rejectingTransport{}}),
		),
		model: ModelClaudeSonnet4_6,
	}
	err := generateSolution(client, []*issue.Issue{{What: "Test issue"}})
	require.ErrorContains(t, err, "401")
}

func TestGenerateSolution_GeminiProvider(t *testing.T) {
	client, err := genai.NewClient(t.Context(), &genai.ClientConfig{
		APIKey:     "test-key",
		Backend:    genai.BackendGeminiAPI,
		HTTPClient: &http.Client{Transport: rejectingTransport{}},
	})
	require.NoError(t, err)
	wrapper := &geminiWrapper{client: client, model: ModelGeminiFlash2_5}
	err = generateSolution(wrapper, []*issue.Issue{{What: "Test issue"}})
	require.ErrorContains(t, err, "401")
}

func TestGenerateSolution_OpenAIProvider(t *testing.T) {
	issues := []*issue.Issue{{What: "Test issue"}}
	err := GenerateSolution("gpt-5.4", "test-key", rejectingProvider(t), true, issues)
	require.ErrorContains(t, err, "401")
}

func TestGenerateSolution_EachIssueGetsItsOwnTimeout(t *testing.T) {
	// Arrange
	issues := []*issue.Issue{
		{What: "Issue 1"},
		{What: "Issue 2"},
	}

	var deadlines []time.Time
	mockClient := new(MockGenAIClient)
	mockClient.On("GenerateSolution", mock.Anything, mock.Anything).
		Run(func(args mock.Arguments) {
			deadline, ok := args.Get(0).(context.Context).Deadline()
			require.True(t, ok)
			deadlines = append(deadlines, deadline)
			time.Sleep(20 * time.Millisecond)
		}).
		Return("Fix", nil).Twice()

	// Act
	err := generateSolution(mockClient, issues)

	// Assert: the second request's deadline is measured from its own start, so it
	// is later than the first one's instead of the same shared deadline.
	require.NoError(t, err)
	require.Len(t, deadlines, 2)
	assert.True(t, deadlines[1].After(deadlines[0]), "second deadline %v should be after the first %v", deadlines[1], deadlines[0])
}
