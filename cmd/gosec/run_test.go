package main

import (
	"encoding/json"
	"errors"
	"flag"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/securego/gosec/v2"
	"github.com/securego/gosec/v2/cmd/vflag"
)

func TestRunLogFile(t *testing.T) {
	oldFlags, oldUsage, oldArgs := flag.CommandLine, flag.Usage, os.Args
	oldDirs, oldLogger, oldVersion := flagDirsExclude, logger, Version
	oldLog, oldQuiet, oldTerse := *flagLogfile, *flagQuiet, *flagTerse
	oldSeverity, oldConfidence := *flagSeverity, *flagConfidence
	t.Cleanup(func() {
		flag.CommandLine, flag.Usage, os.Args = oldFlags, oldUsage, oldArgs
		flagDirsExclude, logger, Version = oldDirs, oldLogger, oldVersion
		*flagLogfile, *flagQuiet, *flagTerse = oldLog, oldQuiet, oldTerse
		*flagSeverity, *flagConfidence = oldSeverity, oldConfidence
	})
	os.Args = []string{"gosec", "."}
	*flagQuiet, *flagTerse = false, false
	for _, tc := range []struct{ severity, confidence, want string }{
		{"invalid", "low", "Invalid severity value"},
		{"low", "invalid", "Invalid confidence value"},
	} {
		flag.CommandLine = flag.NewFlagSet("gosec", flag.ContinueOnError)
		flagDirsExclude = nil
		*flagSeverity, *flagConfidence = tc.severity, tc.confidence
		path := filepath.Join(t.TempDir(), "gosec.log")
		*flagLogfile = path
		if code := run(); code != exitFailure {
			t.Fatalf("got exit code %d, want failure", code)
		}
		data, err := os.ReadFile(filepath.Clean(path))
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(data), tc.want) {
			t.Fatalf("expected %q in log, got %q", tc.want, data)
		}
	}
	flag.CommandLine = flag.NewFlagSet("gosec", flag.ContinueOnError)
	flagDirsExclude = nil
	*flagSeverity, *flagConfidence = "low", "low"
	*flagLogfile = t.TempDir()
	if code := run(); code != exitFailure {
		t.Fatalf("expected failure for a directory as log file, got %d", code)
	}
}

func TestRun_NoInputReturnsFailure(t *testing.T) {
	t.Parallel()

	code := runInSubprocess(t, "no-input")
	if code != exitFailure {
		t.Fatalf("unexpected exit code: got %d want %d", code, exitFailure)
	}
}

func TestRun_VersionReturnsSuccess(t *testing.T) {
	t.Parallel()

	code := runInSubprocess(t, "version")
	if code != exitSuccess {
		t.Fatalf("unexpected exit code: got %d want %d", code, exitSuccess)
	}
}

func TestRun_NonexistentPathReturnsFailure(t *testing.T) {
	t.Parallel()

	code := runInSubprocess(t, "nonexistent-path")
	if code != exitFailure {
		t.Fatalf("unexpected exit code: got %d want %d", code, exitFailure)
	}
}

func TestRun_FlagAfterPackageReturnsFailure(t *testing.T) {
	t.Parallel()

	code := runInSubprocess(t, "flag-after-package")
	if code != exitFailure {
		t.Fatalf("unexpected exit code: got %d want %d", code, exitFailure)
	}
}

func TestRun_RecursiveFlagReportsPathsRelativeToWorkingDir(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "go.mod"), "module example.com/demo\n\ngo 1.22\n")
	writeFile(t, filepath.Join(dir, "main.go"), `package main

import "net"

func main() {
	l, _ := net.Listen("tcp", "0.0.0.0:8080")
	_ = l
}
`)
	out := filepath.Join(t.TempDir(), "report.sarif")

	code := runInSubprocess(t, "recursive-sarif", "GOSEC_RUN_DIR="+dir, "GOSEC_RUN_OUT="+out)
	if code != exitFailure {
		t.Fatalf("unexpected exit code: got %d want %d", code, exitFailure)
	}

	raw, err := os.ReadFile(filepath.Clean(out))
	if err != nil {
		t.Fatalf("failed to read report: %v", err)
	}
	var report struct {
		Runs []struct {
			Results []struct {
				Locations []struct {
					PhysicalLocation struct {
						ArtifactLocation struct {
							URI string `json:"uri"`
						} `json:"artifactLocation"`
					} `json:"physicalLocation"`
				} `json:"locations"`
			} `json:"results"`
		} `json:"runs"`
	}
	if err := json.Unmarshal(raw, &report); err != nil {
		t.Fatalf("failed to parse report: %v", err)
	}
	if len(report.Runs) != 1 || len(report.Runs[0].Results) == 0 {
		t.Fatalf("expected results in the report, got %s", raw)
	}
	for _, result := range report.Runs[0].Results {
		for _, location := range result.Locations {
			if got := location.PhysicalLocation.ArtifactLocation.URI; got != "main.go" {
				t.Fatalf("unexpected artifact URI: got %q want %q", got, "main.go")
			}
		}
	}
}

func TestRun_QuietReportsPackageErrors(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "go.mod"), "module example.com/demo\n\ngo 1.22\n")
	writeFile(t, filepath.Join(dir, "main.go"), "package main\n\nfunc main() {\n\tmissing()\n}\n")
	out := filepath.Join(t.TempDir(), "report.txt")

	code := runInSubprocess(t, "recursive-quiet", "GOSEC_RUN_DIR="+dir, "GOSEC_RUN_OUT="+out)
	if code != exitFailure {
		t.Fatalf("unexpected exit code: got %d want %d", code, exitFailure)
	}

	raw, err := os.ReadFile(filepath.Clean(out))
	if err != nil {
		t.Fatalf("failed to read report: %v", err)
	}
	if !strings.Contains(string(raw), "undefined: missing") {
		t.Fatalf("expected the package error in the report, got %s", raw)
	}
}

func TestRun_QuietJSONReport(t *testing.T) {
	t.Parallel()

	const (
		broken = "package main\n\nfunc main() { missing() }\n"
		clean  = "package main\n\nfunc main() {}\n"
	)

	for _, tc := range []struct {
		name     string
		source   string
		scenario string
		wantExit int
	}{
		{"package error", broken, "quiet-json", exitFailure},
		{"package error with no-fail", broken, "quiet-json-no-fail", exitSuccess},
		{"clean", clean, "quiet-json", exitSuccess},
		{"clean with no-fail", clean, "quiet-json-no-fail", exitSuccess},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			writeFile(t, filepath.Join(dir, "go.mod"), "module example.com/demo\n\ngo 1.22\n")
			writeFile(t, filepath.Join(dir, "main.go"), tc.source)
			out := filepath.Join(t.TempDir(), "report.json")

			code := runInSubprocess(t, tc.scenario, "GOSEC_RUN_DIR="+dir, "GOSEC_RUN_OUT="+out)
			if code != tc.wantExit {
				t.Fatalf("exit code = %d, want %d", code, tc.wantExit)
			}
			if tc.source == clean {
				if _, err := os.Stat(out); !errors.Is(err, os.ErrNotExist) {
					t.Fatalf("expected no report, got %v", err)
				}
				return
			}

			raw, err := os.ReadFile(filepath.Clean(out))
			if err != nil {
				t.Fatalf("failed to read report: %v", err)
			}
			var report gosec.ReportInfo
			if err := json.Unmarshal(raw, &report); err != nil {
				t.Fatalf("failed to parse report: %v", err)
			}
			for file, errs := range report.Errors {
				for _, e := range errs {
					if filepath.Base(file) == "main.go" && strings.Contains(e.Err, "undefined: missing") {
						return
					}
				}
			}
			t.Fatalf("expected the missing symbol error in main.go, got %s", raw)
		})
	}
}

func TestRun_QuietWritesNoReportWhenClean(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "go.mod"), "module example.com/demo\n\ngo 1.22\n")
	writeFile(t, filepath.Join(dir, "main.go"), "package main\n\nfunc main() {}\n")
	out := filepath.Join(t.TempDir(), "report.txt")

	code := runInSubprocess(t, "recursive-quiet", "GOSEC_RUN_DIR="+dir, "GOSEC_RUN_OUT="+out)
	if code != exitSuccess {
		t.Fatalf("unexpected exit code: got %d want %d", code, exitSuccess)
	}
	if _, err := os.Stat(out); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected no report, got %v", err)
	}
}

func writeFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatalf("failed to write %s: %v", path, err)
	}
}

func runInSubprocess(t *testing.T, scenario string, env ...string) int {
	t.Helper()

	executable, err := os.Executable()
	if err != nil {
		t.Fatalf("failed to resolve test executable: %v", err)
	}

	cmd := exec.Command(executable, "-test.run=^TestRunHelperProcess$") // #nosec G204 -- Re-executes only this test binary with a fixed test selector.
	cmd.Env = append(os.Environ(), "GOSEC_RUN_HELPER=1", "GOSEC_RUN_SCENARIO="+scenario)
	cmd.Env = append(cmd.Env, env...)

	err = cmd.Run()
	if err == nil {
		return 0
	}

	var exitErr *exec.ExitError
	if !errors.As(err, &exitErr) {
		t.Fatalf("failed to run helper process: %v", err)
	}

	return exitErr.ExitCode()
}

func TestRunHelperProcess(t *testing.T) {
	_ = t

	if os.Getenv("GOSEC_RUN_HELPER") != "1" {
		return
	}

	scenario := os.Getenv("GOSEC_RUN_SCENARIO")

	flag.CommandLine = flag.NewFlagSet("gosec-helper", flag.ContinueOnError)
	os.Args = []string{"gosec"}

	*flagIgnoreNoSec = false
	*flagShowIgnored = false
	*flagAlternativeNoSec = ""
	*flagEnableAudit = false
	*flagOutput = ""
	*flagConfig = ""
	*flagQuiet = true
	*flagRulesInclude = ""
	flagRulesExclude = vflag.ValidatedFlag{}
	*flagExcludeGenerated = false
	*flagLogfile = ""
	*flagSortIssues = true
	*flagBuildTags = ""
	*flagSeverity = "low"
	*flagConfidence = "low"
	*flagNoFail = false
	*flagScanTests = false
	*flagVersion = false
	*flagStdOut = false
	*flagColor = false
	*flagRecursive = false
	*flagVerbose = ""
	*flagTrackSuppressions = false
	*flagTerse = false
	*flagAiAPIProvider = ""
	*flagAiAPIKey = ""
	*flagAiBaseURL = ""
	*flagAiSkipSSL = false
	flagDirsExclude = nil

	switch scenario {
	case "version":
		*flagVersion = true
	case "nonexistent-path":
		os.Args = []string{"gosec", "/definitely/not/a/path"}
	case "flag-after-package":
		os.Args = []string{"gosec", ".", "-fmt=json"}
	case "recursive-quiet", "quiet-json", "quiet-json-no-fail":
		if scenario != "recursive-quiet" {
			*flagFormat = "json"
			*flagNoFail = scenario == "quiet-json-no-fail"
		}
		if err := os.Chdir(os.Getenv("GOSEC_RUN_DIR")); err != nil {
			os.Exit(2)
		}
		*flagRecursive = true
		*flagOutput = os.Getenv("GOSEC_RUN_OUT")
	case "recursive-sarif":
		if err := os.Chdir(os.Getenv("GOSEC_RUN_DIR")); err != nil {
			os.Exit(2)
		}
		*flagRecursive = true
		*flagFormat = "sarif"
		*flagOutput = os.Getenv("GOSEC_RUN_OUT")
	}

	os.Exit(run())
}
