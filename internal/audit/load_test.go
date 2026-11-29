package audit

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLoadDirectoryGroupsByRegion(t *testing.T) {
	d, err := Load([]string{"testdata/gaps"})
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if got := d.RegionNames(); len(got) != 2 || got[0] != "eu-central-1" || got[1] != "eu-west-1" {
		t.Fatalf("RegionNames = %v", got)
	}
	ew := d.Regions["eu-west-1"]
	if !ew.HasDetector() {
		t.Error("eu-west-1 should have a detector")
	}
	if ew.DetectorID() != "aa11bb22cc33dd44ee55ff6677889900" {
		t.Errorf("DetectorID = %q", ew.DetectorID())
	}
	if ew.Detector == nil || ew.Detector.FindingPublishingFrequency != "SIX_HOURS" {
		t.Errorf("detector not parsed: %+v", ew.Detector)
	}
	if !ew.HasListMembers || len(ew.Members) != 2 {
		t.Errorf("members not parsed: %+v", ew.Members)
	}
	if !ew.HasDestinations || len(ew.Destinations) != 0 {
		t.Errorf("destinations: has=%v n=%d", ew.HasDestinations, len(ew.Destinations))
	}
}

func TestLoadExplicitFileList(t *testing.T) {
	d, err := Load([]string{
		"testdata/clean/list-detectors.eu-west-1.json",
		"testdata/clean/get-detector.eu-west-1.json",
	})
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if len(d.Regions) != 1 {
		t.Fatalf("regions = %v", d.RegionNames())
	}
	if d.Regions["eu-west-1"].Detector == nil {
		t.Error("detector missing")
	}
}

func TestLoadIgnoresUnrelatedFilesButFailsWhenNothingMatches(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "describe-instances.json"), []byte(`{}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := Load([]string{dir}); err == nil {
		t.Fatal("expected an error when no dump file matches")
	}

	if err := os.WriteFile(filepath.Join(dir, "list-detectors.eu-west-1.json"), []byte(`{"DetectorIds":["x"]}`), 0o644); err != nil {
		t.Fatal(err)
	}
	d, err := Load([]string{dir})
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if !d.Regions["eu-west-1"].HasDetector() {
		t.Error("unrelated file should be skipped, the dump still read")
	}
}

func TestLoadRejectsDumpWithoutRegionSuffix(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "get-detector.json"), []byte(`{}`), 0o644); err != nil {
		t.Fatal(err)
	}
	_, err := Load([]string{dir})
	if err == nil || !strings.Contains(err.Error(), "no region in filename") {
		t.Fatalf("err = %v, want a region-in-filename complaint", err)
	}
}

func TestLoadReportsBrokenJSONWithPath(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "get-detector.eu-west-1.json")
	if err := os.WriteFile(p, []byte(`{"Status":`), 0o644); err != nil {
		t.Fatal(err)
	}
	_, err := Load([]string{dir})
	if err == nil || !strings.Contains(err.Error(), "get-detector.eu-west-1.json") {
		t.Fatalf("err = %v, want the file path in the message", err)
	}
}

func TestClassify(t *testing.T) {
	cases := []struct {
		path, verb, region string
		ok                 bool
	}{
		{"dumps/list-detectors.eu-west-1.json", "list-detectors", "eu-west-1", true},
		{"get-detector.ap-southeast-2.json", "get-detector", "ap-southeast-2", true},
		{"list-members.us-gov-west-1.json", "list-members", "us-gov-west-1", true},
		{"list-publishing-destinations.eu-central-1.json", "list-publishing-destinations", "eu-central-1", true},
		{"get-administrator-account.eu-west-1.json", "get-administrator-account", "eu-west-1", true},
		{"describe-instances.eu-west-1.json", "", "", false},
		{"get-detector.json", "get-detector", "", true},
	}
	for _, c := range cases {
		verb, region, ok := classify(c.path)
		if verb != c.verb || region != c.region || ok != c.ok {
			t.Errorf("classify(%q) = (%q,%q,%v), want (%q,%q,%v)",
				c.path, verb, region, ok, c.verb, c.region, c.ok)
		}
	}
}

func TestWriteJSONIsValidAndPerFinding(t *testing.T) {
	d, err := Load([]string{"testdata/gaps"})
	if err != nil {
		t.Fatal(err)
	}
	findings := Audit(d, Options{Regions: []string{"eu-west-1"}})
	var buf strings.Builder
	if err := WriteJSON(&buf, findings); err != nil {
		t.Fatal(err)
	}
	var back []Finding
	if err := json.Unmarshal([]byte(buf.String()), &back); err != nil {
		t.Fatalf("output is not valid JSON: %v\n%s", err, buf.String())
	}
	if len(back) != len(findings) {
		t.Fatalf("round trip lost findings: %d -> %d", len(findings), len(back))
	}
	for _, f := range back {
		if f.Check == "" || f.Severity == "" || f.Region == "" {
			t.Errorf("incomplete finding in JSON: %+v", f)
		}
	}
}

func TestWriteJSONEmptyIsArray(t *testing.T) {
	var buf strings.Builder
	if err := WriteJSON(&buf, nil); err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(buf.String()) != "[]" {
		t.Errorf("empty output = %q, want []", buf.String())
	}
}

func TestWriteTableCleanMessage(t *testing.T) {
	var buf strings.Builder
	if err := WriteTable(&buf, nil, []string{"eu-west-1", "us-east-1"}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(buf.String(), "No GuardDuty coverage gaps across 2 region(s)") {
		t.Errorf("output = %q", buf.String())
	}
}

func TestWriteTableHasHeaderAndSummary(t *testing.T) {
	d, err := Load([]string{"testdata/gaps"})
	if err != nil {
		t.Fatal(err)
	}
	findings := Audit(d, Options{Regions: []string{"eu-west-1"}})
	var buf strings.Builder
	if err := WriteTable(&buf, findings, []string{"eu-west-1"}); err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	if !strings.Contains(out, "SEVERITY") || !strings.Contains(out, "DETAIL") {
		t.Errorf("missing header: %q", out)
	}
	if !strings.Contains(out, "finding(s) across 1 region(s)") {
		t.Errorf("missing summary: %q", out)
	}
}
