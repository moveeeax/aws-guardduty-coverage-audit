package audit

import (
	"regexp"
	"strings"
	"testing"
)

func load(t *testing.T, dir string) *Dumps {
	t.Helper()
	d, err := Load([]string{"testdata/" + dir})
	if err != nil {
		t.Fatalf("Load(%s): %v", dir, err)
	}
	return d
}

// find returns the findings for one check id.
func find(findings []Finding, check string) []Finding {
	var out []Finding
	for _, f := range findings {
		if f.Check == check {
			out = append(out, f)
		}
	}
	return out
}

func TestCleanFixtureHasNoFindings(t *testing.T) {
	d := load(t, "clean")
	got := Audit(d, Options{Regions: []string{"eu-west-1"}})
	if len(got) != 0 {
		t.Fatalf("expected no findings, got %d: %+v", len(got), got)
	}
}

func TestExpectedRegionWithoutDumpIsNoDetector(t *testing.T) {
	d := load(t, "gaps")
	got := Audit(d, Options{Regions: []string{"eu-west-1", "us-east-1"}})
	nd := find(got, CheckNoDetector)
	if len(nd) != 1 {
		t.Fatalf("expected 1 no-detector finding, got %d: %+v", len(nd), nd)
	}
	if nd[0].Region != "us-east-1" {
		t.Errorf("region = %q, want us-east-1", nd[0].Region)
	}
	if nd[0].Severity != High {
		t.Errorf("severity = %q, want high", nd[0].Severity)
	}
}

func TestDisabledPlanIsReportedAndEnabledPlanIsNot(t *testing.T) {
	d := load(t, "gaps")
	got := Audit(d, Options{Regions: []string{"eu-west-1"}})
	plans := find(got, CheckPlanOff)
	// S3_DATA_EVENTS is DISABLED, EKS_AUDIT_LOGS is absent entirely.
	if len(plans) != 2 {
		t.Fatalf("expected 2 protection-plan-off findings, got %d: %+v", len(plans), plans)
	}
	var names []string
	for _, p := range plans {
		names = append(names, p.Detail)
		if p.Severity != Medium {
			t.Errorf("severity = %q, want medium", p.Severity)
		}
	}
	joined := strings.Join(names, "|")
	for _, want := range []string{"S3_DATA_EVENTS is disabled", "EKS_AUDIT_LOGS is absent"} {
		if !strings.Contains(joined, want) {
			t.Errorf("details %q missing %q", joined, want)
		}
	}
	for _, enabled := range []string{"RDS_LOGIN_EVENTS", "LAMBDA_NETWORK_LOGS", "EBS_MALWARE_PROTECTION"} {
		if strings.Contains(joined, enabled) {
			t.Errorf("enabled plan %s should not be reported: %q", enabled, joined)
		}
	}

	clean := Audit(load(t, "clean"), Options{Regions: []string{"eu-west-1"}})
	if p := find(clean, CheckPlanOff); len(p) != 0 {
		t.Errorf("fully enabled detector produced %d plan findings: %+v", len(p), p)
	}
}

func TestSixHourFrequencyIsLowSeverity(t *testing.T) {
	d := load(t, "gaps")
	got := find(Audit(d, Options{Regions: []string{"eu-west-1"}}), CheckSlowPublishing)
	if len(got) != 1 {
		t.Fatalf("expected 1 slow-publishing finding, got %d", len(got))
	}
	if got[0].Severity != Low {
		t.Errorf("severity = %q, want low", got[0].Severity)
	}
	if !strings.Contains(got[0].Detail, "SIX_HOURS") {
		t.Errorf("detail = %q, want it to name SIX_HOURS", got[0].Detail)
	}
}

func TestDisabledDetectorIsHighAndSkipsPlanChecks(t *testing.T) {
	d := load(t, "gaps")
	got := Audit(d, Options{Regions: []string{"eu-central-1"}})
	dis := find(got, CheckDetectorDisabled)
	if len(dis) != 1 || dis[0].Severity != High {
		t.Fatalf("expected 1 high detector-disabled finding, got %+v", dis)
	}
	if p := find(got, CheckPlanOff); len(p) != 0 {
		t.Errorf("a disabled detector should not also report plan findings: %+v", p)
	}
}

func TestMemberStateCreatedIsReportedAndEnabledIsNot(t *testing.T) {
	got := find(Audit(load(t, "gaps"), Options{Regions: []string{"eu-west-1"}}), CheckMemberNotEnabled)
	if len(got) != 1 {
		t.Fatalf("expected 1 member-not-enabled finding, got %d: %+v", len(got), got)
	}
	if got[0].Resource != "444455556666" {
		t.Errorf("resource = %q, want the Created member account", got[0].Resource)
	}
	if got[0].Severity != Medium {
		t.Errorf("severity = %q, want medium", got[0].Severity)
	}
}

func TestEmptyDestinationListIsNoFindingExport(t *testing.T) {
	got := find(Audit(load(t, "gaps"), Options{Regions: []string{"eu-west-1"}}), CheckNoExport)
	if len(got) != 1 {
		t.Fatalf("expected 1 no-finding-export finding, got %d: %+v", len(got), got)
	}
	if !strings.Contains(got[0].Detail, "no publishing destination") {
		t.Errorf("detail = %q", got[0].Detail)
	}
}

func TestDestinationNotPublishingIsReported(t *testing.T) {
	got := find(Audit(load(t, "standalone"), Options{Regions: []string{"eu-west-1"}}), CheckNoExport)
	if len(got) != 1 {
		t.Fatalf("expected 1 no-finding-export finding, got %d: %+v", len(got), got)
	}
	if !strings.Contains(got[0].Detail, "PENDING_VERIFICATION") {
		t.Errorf("detail = %q, want the destination status", got[0].Detail)
	}
}

func TestExpectOrgFlagsStandaloneDetector(t *testing.T) {
	d := load(t, "standalone")
	opt := Options{Regions: []string{"eu-west-1"}}
	if got := find(Audit(d, opt), CheckOrgNotAttached); len(got) != 0 {
		t.Fatalf("org check should be off by default, got %+v", got)
	}
	opt.ExpectOrg = true
	got := find(Audit(d, opt), CheckOrgNotAttached)
	if len(got) != 1 {
		t.Fatalf("expected 1 org-not-attached finding, got %d", len(got))
	}

	// An administrator account (it has members) is attached, so it is not flagged.
	admin := load(t, "clean")
	if got := find(Audit(admin, Options{Regions: []string{"eu-west-1"}, ExpectOrg: true}), CheckOrgNotAttached); len(got) != 0 {
		t.Errorf("an org administrator should not be flagged: %+v", got)
	}
}

func TestLegacyDataSourcesShapeIsUnderstood(t *testing.T) {
	got := find(Audit(load(t, "legacy"), Options{Regions: []string{"ap-south-1"}}), CheckPlanOff)
	// S3Logs ENABLED, EBS malware ENABLED, Kubernetes audit DISABLED,
	// RDS_LOGIN_EVENTS and LAMBDA_NETWORK_LOGS absent from the old shape.
	if len(got) != 3 {
		t.Fatalf("expected 3 plan findings, got %d: %+v", len(got), got)
	}
	joined := ""
	for _, f := range got {
		joined += f.Detail + "|"
	}
	if !strings.Contains(joined, "EKS_AUDIT_LOGS is disabled") {
		t.Errorf("details = %q, want the legacy Kubernetes audit log status", joined)
	}
	if strings.Contains(joined, "S3_DATA_EVENTS") {
		t.Errorf("legacy S3Logs ENABLED should map to S3_DATA_EVENTS enabled: %q", joined)
	}
}

func TestOnlyFiltersChecks(t *testing.T) {
	d := load(t, "gaps")
	opt := Options{
		Regions: []string{"eu-west-1", "us-east-1"},
		Only:    map[string]bool{CheckNoDetector: true},
	}
	got := Audit(d, opt)
	if len(got) != 1 || got[0].Check != CheckNoDetector {
		t.Fatalf("--only did not filter: %+v", got)
	}
}

func TestIgnoreRegionDropsRegion(t *testing.T) {
	d := load(t, "gaps")
	opt := Options{
		Regions:      []string{"eu-west-1", "us-east-1"},
		IgnoreRegion: regexp.MustCompile(`^us-`),
	}
	for _, f := range Audit(d, opt) {
		if strings.HasPrefix(f.Region, "us-") {
			t.Fatalf("ignored region still reported: %+v", f)
		}
	}
	if got := d.AuditedRegions(opt); len(got) != 1 || got[0] != "eu-west-1" {
		t.Errorf("AuditedRegions = %v, want [eu-west-1]", got)
	}
}

func TestDefaultRegionsUnionDumpsAndCommon(t *testing.T) {
	d := load(t, "legacy")
	got := d.ExpectedRegions(Options{})
	want := map[string]bool{"ap-south-1": true}
	for _, r := range CommonRegions {
		want[r] = true
	}
	if len(got) != len(want) {
		t.Fatalf("ExpectedRegions = %v, want %d entries", got, len(want))
	}
	for _, r := range got {
		if !want[r] {
			t.Errorf("unexpected region %q in %v", r, got)
		}
	}
}

func TestGateThreshold(t *testing.T) {
	highOnly := []Finding{{Severity: High}}
	lowOnly := []Finding{{Severity: Low}}
	cases := []struct {
		name     string
		findings []Finding
		failOn   string
		want     bool
	}{
		{"high finding gates on high", highOnly, High, true},
		{"low finding does not gate on high", lowOnly, High, false},
		{"low finding gates on low", lowOnly, Low, true},
		{"nothing gates on none", highOnly, "none", false},
		{"empty never gates", nil, Low, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := Gate(c.findings, c.failOn); got != c.want {
				t.Errorf("Gate = %v, want %v", got, c.want)
			}
		})
	}
}

func TestFindingsSortedBySeverity(t *testing.T) {
	d := load(t, "gaps")
	got := Audit(d, Options{Regions: []string{"eu-west-1", "eu-central-1", "us-east-1"}})
	if len(got) < 3 {
		t.Fatalf("expected several findings, got %d", len(got))
	}
	prev := 4
	for _, f := range got {
		r := SeverityRank(f.Severity)
		if r > prev {
			t.Fatalf("findings not sorted by severity: %+v", got)
		}
		prev = r
	}
}
