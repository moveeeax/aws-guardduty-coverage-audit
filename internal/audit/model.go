package audit

// ProtectionPlans are the GuardDuty features that each have their own toggle and
// default to off on detectors created before the feature shipped.
var ProtectionPlans = []string{
	"S3_DATA_EVENTS",
	"EKS_AUDIT_LOGS",
	"EBS_MALWARE_PROTECTION",
	"RDS_LOGIN_EVENTS",
	"LAMBDA_NETWORK_LOGS",
}

// WantedPublishingFrequency is the only setting that gets findings out in time to
// matter during an incident. Everything else is a delay measured in hours.
const WantedPublishingFrequency = "FIFTEEN_MINUTES"

// ListDetectors mirrors `aws guardduty list-detectors`.
type ListDetectors struct {
	DetectorIDs []string `json:"DetectorIds"`
}

// Detector mirrors `aws guardduty get-detector`.
type Detector struct {
	Status                     string       `json:"Status"`
	FindingPublishingFrequency string       `json:"FindingPublishingFrequency"`
	ServiceRole                string       `json:"ServiceRole"`
	Features                   []Feature    `json:"Features"`
	DataSources                *DataSources `json:"DataSources"`
}

// Feature is one entry of the modern `Features` array.
type Feature struct {
	Name   string `json:"Name"`
	Status string `json:"Status"`
}

type statusHolder struct {
	Status string `json:"Status"`
}

// DataSources is the pre-Features shape that older dumps and older regions still
// return. It carries three of the five plans and nothing else.
type DataSources struct {
	S3Logs            *statusHolder      `json:"S3Logs"`
	Kubernetes        *kubernetesSource  `json:"Kubernetes"`
	MalwareProtection *malwareProtection `json:"MalwareProtection"`
}

type kubernetesSource struct {
	AuditLogs *statusHolder `json:"AuditLogs"`
}

type malwareProtection struct {
	ScanEc2InstanceWithFindings *ec2Scan `json:"ScanEc2InstanceWithFindings"`
}

type ec2Scan struct {
	EbsVolumes *statusHolder `json:"EbsVolumes"`
}

// PlanStatus reports the status of one protection plan. ok is false when the dump
// says nothing about the plan at all, which for an audit means "not enabled".
func (d *Detector) PlanStatus(plan string) (status string, ok bool) {
	for _, f := range d.Features {
		if f.Name == plan {
			return f.Status, true
		}
	}
	if d.DataSources == nil {
		return "", false
	}
	switch plan {
	case "S3_DATA_EVENTS":
		if s := d.DataSources.S3Logs; s != nil {
			return s.Status, true
		}
	case "EKS_AUDIT_LOGS":
		if k := d.DataSources.Kubernetes; k != nil && k.AuditLogs != nil {
			return k.AuditLogs.Status, true
		}
	case "EBS_MALWARE_PROTECTION":
		if m := d.DataSources.MalwareProtection; m != nil &&
			m.ScanEc2InstanceWithFindings != nil &&
			m.ScanEc2InstanceWithFindings.EbsVolumes != nil {
			return m.ScanEc2InstanceWithFindings.EbsVolumes.Status, true
		}
	}
	return "", false
}

// Enabled reports whether the detector itself is on.
func (d *Detector) Enabled() bool { return d.Status == "ENABLED" }

// ListMembers mirrors `aws guardduty list-members`.
type ListMembers struct {
	Members []Member `json:"Members"`
}

// Member is one account in a delegated-admin organization.
type Member struct {
	AccountID          string `json:"AccountId"`
	Email              string `json:"Email"`
	RelationshipStatus string `json:"RelationshipStatus"`
}

// GetAdministratorAccount mirrors `aws guardduty get-administrator-account`.
type GetAdministratorAccount struct {
	Administrator *Administrator `json:"Administrator"`
}

// Administrator is the delegated admin this account reports to, if any.
type Administrator struct {
	AccountID          string `json:"AccountId"`
	RelationshipStatus string `json:"RelationshipStatus"`
}

// ListPublishingDestinations mirrors `aws guardduty list-publishing-destinations`.
type ListPublishingDestinations struct {
	Destinations []Destination `json:"Destinations"`
}

// Destination is a finding export target (an S3 bucket, in practice).
type Destination struct {
	DestinationID   string `json:"DestinationId"`
	DestinationType string `json:"DestinationType"`
	Status          string `json:"Status"`
}

// RegionDump collects every dump file found for one region. The Has* flags matter:
// an absent file is "unknown", not "empty", and the checks treat them differently.
type RegionDump struct {
	Region string

	HasListDetectors bool
	DetectorIDs      []string

	Detector *Detector

	HasListMembers bool
	Members        []Member

	Administrator *Administrator

	HasDestinations bool
	Destinations    []Destination
}

// HasDetector reports whether list-detectors found a detector in the region.
func (r *RegionDump) HasDetector() bool {
	return r != nil && r.HasListDetectors && len(r.DetectorIDs) > 0
}

// DetectorID returns the first detector id, or "-" when there is none.
func (r *RegionDump) DetectorID() string {
	if r == nil || len(r.DetectorIDs) == 0 {
		return "-"
	}
	return r.DetectorIDs[0]
}

// Dumps is the whole offline input set, keyed by region.
type Dumps struct {
	Regions map[string]*RegionDump
}

// RegionNames returns the regions present in the dumps, sorted.
func (d *Dumps) RegionNames() []string {
	out := make([]string, 0, len(d.Regions))
	for r := range d.Regions {
		out = append(out, r)
	}
	sortStrings(out)
	return out
}
