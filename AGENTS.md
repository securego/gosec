# AGENTS.md

## Project overview

gosec is a static security checker for Go. It inspects abstract syntax trees
(AST), single static assignment (SSA) form, and data flow to identify potential
vulnerabilities without running the code under analysis.

## Repository structure

- `cmd/gosec/` — CLI entry point and flags.
- `rules/` — AST-based checks.
- `analyzers/` — SSA and taint analyzers.
- `taint/` — Source-to-sink data flow analysis.
- `issue/` and `cwe/` — Findings, rule-to-CWE mappings, and CWE definitions.
- `report/` — Output formatters.
- `testutils/` — Sample Go programs used by tests.

## Build and test

Use the Go version specified in `go.mod`. Run commands from the repository root:

- `go build ./cmd/gosec/` — Build the CLI.
- `go test ./analyzers/...` — Run tests for a specific subtree.
- `go test -count=1 ./...` — Run all tests without cached results.
- `make golangci` — Run the configured linter.
- `make test` — Run the race build, formatting, vet, security scans, and Ginkgo
  tests. This target can reformat files and install `govulncheck`.

## Code style and conventions

- New and modified Go code must follow the
  [Uber Go Style Guide](https://github.com/uber-go/guide/blob/master/style.md).
  Existing project conventions and `.golangci.yml` take precedence in conflicts.
- Use [Effective Go](https://go.dev/doc/effective_go) and
  [Go Code Review Comments](https://go.dev/wiki/CodeReviewComments) for
  additional guidance on idiomatic Go.
- Format changed Go files with `gofmt`.
- Reuse existing helpers before adding abstractions or dependencies.
- Handle errors explicitly and include enough context to diagnose failures.

## Static analysis guidelines

- Use AST rules for purely syntactic checks. Prefer SSA analyzers when a check
  needs to track values or reason about control flow.
- Use `taint.NewGosecAnalyzer` for source-to-sink checks.
- Reuse analysis results and avoid repeated AST or SSA traversals, especially
  inside per-node or per-instruction loops.

## Adding security rules

1. Check [RULES.md](RULES.md) for overlapping checks and existing, retired,
   or reassigned rule IDs.
2. Follow a similar rule or analyzer and the implementation steps in
   [DEVELOPMENT.md](DEVELOPMENT.md).
3. Register the check in `rules/rulelist.go` or `analyzers/analyzerslist.go`.
4. Map the rule to the appropriate CWE in `issue/issue.go`. Add a definition
   in `cwe/data.go` only if it is missing.
5. Add at least two vulnerable and two safe examples in `testutils/` and
   exercise them in automated tests.
6. Update `RULES.md` and the relevant sections of `README.md`.

## Testing guidelines

- Add or update tests for behavior changes. For bug fixes, include a regression
  test that reproduces the original problem.
- When fixing a false positive, verify that a similar vulnerable example still
  triggers a finding. For a missed finding, verify that the safe variant stays clean.
- Run focused tests first, then the full suite and linter for Go changes.

## Security considerations

- Treat analyzed source as untrusted. Do not execute it to determine findings.
- Handle missing type information and incomplete input without panicking.
- Do not suppress findings or disable checks to make tests pass. Document the
  reason for any intentional suppression.

## Pull requests

- Keep changes focused. Avoid unrelated refactoring and formatting changes.
- Document changes to CLI behavior, rule configuration, or report formats.
- Explain the problem, the change, and how it was verified. Flag any checks
  that could not be run.
