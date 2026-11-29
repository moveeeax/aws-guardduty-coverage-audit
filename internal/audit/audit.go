package audit

import (
	"fmt"
	"regexp"
	"sort"
)

// Check ids. These are the values accepted by --only.
const (
	CheckNoDetector       = "no-detector"
	CheckDetectorDisabled = "detector-disabled"
	CheckPlanOff          = "protection-plan-off"
	CheckSlowPublishing   = "slow-publishing"
	CheckNoExport         = "no-finding-export"
	CheckMemberNotEnabled = "member-not-enabled"
	CheckOrgNotAttached   = "org-not-attached"
)

// Checks is the full list, in report order.
var Checks = []string{
	CheckNoDetector,
	CheckDetectorDisabled,
	CheckPlanOff,
	CheckSlowPublishing,
	CheckNoExport,
	CheckMemberNotEnabled,
	CheckOrgNotAttached,
}

// Severities, lowest first.
const (
	Low    = "low"
	Medium = "medium"
	High   = "high"
)

// Severities lists the thresholds --fail-on accepts, lowest first.
var Severities = []string{Low, Medium, High}

// SeverityRank turns a severity into a comparable number. Unknown severities rank 0.
func SeverityRank(s string) int {
	switch s {
	case Low:
		return 1
	case Medium:
		return 2
	case High:
		return 3
	}
	return 0
}

// CommonRegions is the fallback expectation when --regions is not given: the
// regions almost every account actually runs something in. GuardDuty being
// per-region, an account with workloads here and no detector is unmonitored.
var CommonRegions = []string{"us-east-1", "us-west-2", "eu-west-1", "eu-central-1"}

// Finding is one problem worth a line of output.
type Finding struct {
	Check    string `json:"check"`
	Severity string `json:"severity"`
	Region   string `json:"region"`
	Resource string `json:"resource"`
	Detail   string `json:"detail"`
}

// Options controls which regions are expected and which checks run.
type Options struct {
	// Regions is the expected region list. Empty means "regions present in the
	// dumps, plus CommonRegions".
	Regions []string
	// Only, when non-empty, restricts the report to these check ids.
	Only map[string]bool
	// IgnoreRegion drops matching regions from the report entirely.
	IgnoreRegion *regexp.Regexp
	// ExpectOrg turns a standalone detector into a finding.
	ExpectOrg bool
}

func (o Options) wants(check string) bool {
	if len(o.Only) == 0 {
		return true
	}
	return o.Only[check]
}

// ExpectedRegions resolves the region list the audit holds the account to.
func (d *Dumps) ExpectedRegions(opt Options) []string {
	if len(opt.Regions) > 0 {
		out := append([]string(nil), opt.Regions...)
		sort.Strings(out)
		return dedupe(out)
	}
	seen := map[string]bool{}
	var out []string
	for _, r := range append(d.RegionNames(), CommonRegions...) {
		if !seen[r] {
			seen[r] = true
			out = append(out, r)
		}
	}
	sort.Strings(out)
	return out
}

func dedupe(sorted []string) []string {
	out := sorted[:0]
	var prev string
	for i, s := range sorted {
		if i > 0 && s == prev {
			continue
		}
		prev = s
		out = append(out, s)
	}
	return out
}

// AuditedRegions is ExpectedRegions minus whatever --ignore-region drops. This is
// the set the report actually speaks for.
func (d *Dumps) AuditedRegions(opt Options) []string {
	var out []string
	for _, r := range d.ExpectedRegions(opt) {
		if opt.IgnoreRegion != nil && opt.IgnoreRegion.MatchString(r) {
			continue
		}
		out = append(out, r)
	}
	return out
}

// Audit runs every enabled check over the dumps and returns the findings, sorted
// by severity then region.
func Audit(d *Dumps, opt Options) []Finding {
	var out []Finding
	add := func(f Finding) {
		if opt.wants(f.Check) {
			out = append(out, f)
		}
	}

	for _, region := range d.ExpectedRegions(opt) {
		if opt.IgnoreRegion != nil && opt.IgnoreRegion.MatchString(region) {
			continue
		}
		rd := d.Regions[region]

		if !rd.HasDetector() {
			add(Finding{
				Check:    CheckNoDetector,
				Severity: High,
				Region:   region,
				Resource: "-",
				Detail:   "no GuardDuty detector in this region: nothing here produces findings",
			})
			continue
		}

		id := rd.DetectorID()
		if det := rd.Detector; det != nil {
			if !det.Enabled() {
				status := det.Status
				if status == "" {
					status = "unknown"
				}
				add(Finding{
					Check:    CheckDetectorDisabled,
					Severity: High,
					Region:   region,
					Resource: id,
					Detail:   fmt.Sprintf("detector exists but Status=%s", status),
				})
			} else {
				auditDetector(add, region, id, det, rd)
			}
		}

		auditOrg(add, region, id, rd, opt)
	}

	sort.SliceStable(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if ra, rb := SeverityRank(a.Severity), SeverityRank(b.Severity); ra != rb {
			return ra > rb
		}
		if a.Region != b.Region {
			return a.Region < b.Region
		}
		if a.Check != b.Check {
			return checkOrder(a.Check) < checkOrder(b.Check)
		}
		return a.Resource < b.Resource
	})
	return out
}

func auditDetector(add func(Finding), region, id string, det *Detector, rd *RegionDump) {
	for _, plan := range ProtectionPlans {
		status, known := det.PlanStatus(plan)
		if known && status == "ENABLED" {
			continue
		}
		detail := fmt.Sprintf("%s is %s", plan, lower(status))
		if !known {
			detail = fmt.Sprintf("%s is absent from the detector: never enabled", plan)
		}
		add(Finding{
			Check:    CheckPlanOff,
			Severity: Medium,
			Region:   region,
			Resource: id,
			Detail:   detail,
		})
	}

	if freq := det.FindingPublishingFrequency; freq != WantedPublishingFrequency && freq != "" {
		add(Finding{
			Check:    CheckSlowPublishing,
			Severity: Low,
			Region:   region,
			Resource: id,
			Detail:   fmt.Sprintf("FindingPublishingFrequency=%s, findings arrive late", freq),
		})
	}

	if !rd.HasDestinations {
		return
	}
	if len(rd.Destinations) == 0 {
		add(Finding{
			Check:    CheckNoExport,
			Severity: Medium,
			Region:   region,
			Resource: id,
			Detail:   "no publishing destination: findings never leave GuardDuty",
		})
		return
	}
	for _, dst := range rd.Destinations {
		if dst.Status == "PUBLISHING" {
			continue
		}
		add(Finding{
			Check:    CheckNoExport,
			Severity: Medium,
			Region:   region,
			Resource: dst.DestinationID,
			Detail:   fmt.Sprintf("%s destination Status=%s", dst.DestinationType, dst.Status),
		})
	}
}

func auditOrg(add func(Finding), region, id string, rd *RegionDump, opt Options) {
	for _, m := range rd.Members {
		if m.RelationshipStatus == "Enabled" {
			continue
		}
		add(Finding{
			Check:    CheckMemberNotEnabled,
			Severity: Medium,
			Region:   region,
			Resource: m.AccountID,
			Detail:   fmt.Sprintf("member RelationshipStatus=%s, this account is not covered", m.RelationshipStatus),
		})
	}

	if !opt.ExpectOrg {
		return
	}
	isAdmin := len(rd.Members) > 0
	isMember := rd.Administrator != nil && rd.Administrator.AccountID != ""
	if isAdmin || isMember {
		return
	}
	add(Finding{
		Check:    CheckOrgNotAttached,
		Severity: Medium,
		Region:   region,
		Resource: id,
		Detail:   "detector is neither an organization administrator nor a member",
	})
}

func checkOrder(c string) int {
	for i, k := range Checks {
		if k == c {
			return i
		}
	}
	return len(Checks)
}

func lower(s string) string {
	if s == "" {
		return "unset"
	}
	b := []byte(s)
	for i, c := range b {
		if c >= 'A' && c <= 'Z' {
			b[i] = c + 32
		}
	}
	return string(b)
}

// Gate reports whether any finding is at or above the threshold severity.
func Gate(findings []Finding, failOn string) bool {
	want := SeverityRank(failOn)
	if want == 0 {
		return false
	}
	for _, f := range findings {
		if SeverityRank(f.Severity) >= want {
			return true
		}
	}
	return false
}
