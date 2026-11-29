package main

import (
	"encoding/json"
	"strings"
	"testing"
)

const fixtures = "../../internal/audit/testdata"

func runArgs(t *testing.T, args ...string) (code int, stdout, stderr string) {
	t.Helper()
	var out, errb strings.Builder
	code = run(args, &out, &errb)
	return code, out.String(), errb.String()
}

func TestCleanDumpsExitZero(t *testing.T) {
	code, out, _ := runArgs(t, "--from-files", fixtures+"/clean", "--regions", "eu-west-1")
	if code != exitClean {
		t.Fatalf("exit = %d, want 0\n%s", code, out)
	}
	if !strings.Contains(out, "No GuardDuty coverage gaps") {
		t.Errorf("stdout = %q", out)
	}
}

func TestFailOnHighExitsOneOnlyWithHighFinding(t *testing.T) {
	// eu-west-1 in the gaps fixture has medium and low findings, no high one.
	code, _, _ := runArgs(t, "--from-files", fixtures+"/gaps", "--regions", "eu-west-1", "--fail-on", "high")
	if code != exitClean {
		t.Errorf("exit = %d, want 0 when no high finding exists", code)
	}

	code, _, _ = runArgs(t, "--from-files", fixtures+"/gaps", "--regions", "eu-west-1", "--fail-on", "medium")
	if code != exitFindings {
		t.Errorf("exit = %d, want 1 with medium findings and --fail-on medium", code)
	}

	// us-east-1 has no dump at all, which is a high finding.
	code, _, _ = runArgs(t, "--from-files", fixtures+"/gaps", "--regions", "us-east-1", "--fail-on", "high")
	if code != exitFindings {
		t.Errorf("exit = %d, want 1 with a high finding", code)
	}
}

func TestJSONOutputIsParseable(t *testing.T) {
	code, out, _ := runArgs(t, "--from-files", fixtures+"/gaps", "--regions", "eu-west-1,us-east-1",
		"--only", "no-detector,protection-plan-off", "--json", "--fail-on", "high")
	if code != exitFindings {
		t.Fatalf("exit = %d, want 1", code)
	}
	var findings []map[string]any
	if err := json.Unmarshal([]byte(out), &findings); err != nil {
		t.Fatalf("not JSON: %v\n%s", err, out)
	}
	if len(findings) != 3 {
		t.Fatalf("findings = %d, want 3 (1 no-detector + 2 plan): %s", len(findings), out)
	}
	for _, f := range findings {
		switch f["check"] {
		case "no-detector", "protection-plan-off":
		default:
			t.Errorf("--only leaked check %v", f["check"])
		}
	}
}

func TestMissingFromFilesIsUsageError(t *testing.T) {
	code, _, errb := runArgs(t)
	if code != exitUsage {
		t.Fatalf("exit = %d, want 2", code)
	}
	if !strings.Contains(errb, "--from-files is required") {
		t.Errorf("stderr = %q", errb)
	}
}

func TestBadFlagValuesAreUsageErrors(t *testing.T) {
	cases := [][]string{
		{"--from-files", fixtures + "/clean", "--fail-on", "critical"},
		{"--from-files", fixtures + "/clean", "--only", "no-such-check"},
		{"--from-files", fixtures + "/clean", "--ignore-region", "([a-z"},
		{"--from-files", "/nonexistent/dumps"},
		{"--nope"},
	}
	for _, args := range cases {
		if code, _, _ := runArgs(t, args...); code != exitUsage {
			t.Errorf("run(%v) exit = %d, want 2", args, code)
		}
	}
}

func TestIgnoreRegionSuppressesFindings(t *testing.T) {
	code, out, _ := runArgs(t, "--from-files", fixtures+"/gaps",
		"--regions", "eu-west-1,us-east-1", "--ignore-region", "^us-", "--fail-on", "high")
	if code != exitClean {
		t.Fatalf("exit = %d, want 0 after ignoring us-east-1\n%s", code, out)
	}
	if strings.Contains(out, "us-east-1") {
		t.Errorf("ignored region present in output: %q", out)
	}
}

func TestExpectOrgFlag(t *testing.T) {
	code, out, _ := runArgs(t, "--from-files", fixtures+"/standalone", "--regions", "eu-west-1",
		"--expect-org", "--only", "org-not-attached", "--fail-on", "medium")
	if code != exitFindings {
		t.Fatalf("exit = %d, want 1\n%s", code, out)
	}
	if !strings.Contains(out, "org-not-attached") {
		t.Errorf("stdout = %q", out)
	}
}

func TestVersionFlag(t *testing.T) {
	code, out, _ := runArgs(t, "--version")
	if code != exitClean {
		t.Fatalf("exit = %d, want 0", code)
	}
	if !strings.Contains(out, "aws-guardduty-coverage-audit") {
		t.Errorf("stdout = %q", out)
	}
}

func TestHelpDocumentsEveryFlag(t *testing.T) {
	_, _, errb := runArgs(t, "--help")
	for _, flag := range []string{
		"-from-files", "-regions", "-only", "-ignore-region",
		"-expect-org", "-fail-on", "-json", "-version",
	} {
		if !strings.Contains(errb, flag) {
			t.Errorf("--help does not document %s:\n%s", flag, errb)
		}
	}
}
