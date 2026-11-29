# aws-guardduty-coverage-audit

[![ci](https://github.com/moveeeax/aws-guardduty-coverage-audit/actions/workflows/ci.yml/badge.svg)](https://github.com/moveeeax/aws-guardduty-coverage-audit/actions/workflows/ci.yml)
[![go](https://img.shields.io/badge/go-1.22%2B-00ADD8)](https://go.dev/dl/)
[![license](https://img.shields.io/badge/license-MIT-blue)](LICENSE)

Finds the places GuardDuty is not actually watching: regions with no detector, protection plans that were never switched on, detectors publishing every six hours, findings that are not exported anywhere, and member accounts stuck in `Created` or `Invited`.

It reads saved `aws guardduty` JSON, so it runs in CI with no credentials and no network.

## Why

GuardDuty is per-region. Enabling it in the region you work in leaves every other region unmonitored, and an attacker spinning up instances in `ap-south-1` produces no findings at all. Even where the detector exists, `S3_DATA_EVENTS`, `EKS_AUDIT_LOGS`, `EBS_MALWARE_PROTECTION`, `RDS_LOGIN_EVENTS` and `LAMBDA_NETWORK_LOGS` are separate toggles that default to off on detectors created before each feature shipped. `FindingPublishingFrequency` defaults to `SIX_HOURS`. The console answers one region and one account at a time, which is why nobody checks.

## Install

```sh
go install github.com/moveeeax/aws-guardduty-coverage-audit/cmd/aws-guardduty-coverage-audit@latest
```

Or build from a checkout:

```sh
go build -o aws-guardduty-coverage-audit ./cmd/aws-guardduty-coverage-audit
```

## Usage

Collect the dumps (read-only calls), then audit them:

```sh
./examples/collect.sh dumps eu-west-1 eu-central-1 us-east-1

aws-guardduty-coverage-audit --from-files dumps/ \
  --regions eu-west-1,eu-central-1,us-east-1,ap-south-1
```

Against the dumps committed in `examples/`:

```console
$ aws-guardduty-coverage-audit --from-files examples/dumps \
    --regions eu-west-1,eu-central-1,us-east-1,ap-south-1
SEVERITY  CHECK                REGION        RESOURCE                          DETAIL
high      no-detector          ap-south-1    -                                 no GuardDuty detector in this region: nothing here produces findings
high      detector-disabled    us-east-1     5f4e3d2c1b0a99887766554433221100  detector exists but Status=DISABLED
medium    no-finding-export    eu-central-1  98zyx76w543v2ut109sr8qp7on6ml5k4  no publishing destination: findings never leave GuardDuty
medium    protection-plan-off  eu-west-1     12abc34d567e8fa901bc2d34e56789f0  S3_DATA_EVENTS is disabled
medium    protection-plan-off  eu-west-1     12abc34d567e8fa901bc2d34e56789f0  EBS_MALWARE_PROTECTION is disabled
medium    protection-plan-off  eu-west-1     12abc34d567e8fa901bc2d34e56789f0  LAMBDA_NETWORK_LOGS is absent from the detector: never enabled
medium    member-not-enabled   eu-west-1     444455556666                      member RelationshipStatus=Created, this account is not covered
medium    member-not-enabled   eu-west-1     555566667777                      member RelationshipStatus=Invited, this account is not covered
low       slow-publishing      eu-west-1     12abc34d567e8fa901bc2d34e56789f0  FindingPublishingFrequency=SIX_HOURS, findings arrive late

9 finding(s) across 4 region(s): 2 high, 6 medium, 1 low

$ echo $?
1
```

Gate a pipeline on the blocking ones only:

```sh
aws-guardduty-coverage-audit --from-files dumps/ \
  --only no-detector,protection-plan-off --json --fail-on high
```

## Checks

| Check | Severity | Fires when |
| --- | --- | --- |
| `no-detector` | high | A region in `--regions` has no detector at all |
| `detector-disabled` | high | The detector exists with `Status` other than `ENABLED` |
| `protection-plan-off` | medium | A protection plan is `DISABLED` or absent from the detector |
| `no-finding-export` | medium | No publishing destination, or one whose `Status` is not `PUBLISHING` |
| `member-not-enabled` | medium | An organization member is in any state other than `Enabled` |
| `org-not-attached` | medium | With `--expect-org`, a detector that is neither administrator nor member |
| `slow-publishing` | low | `FindingPublishingFrequency` is not `FIFTEEN_MINUTES` |

## Flags

| Flag | Meaning |
| --- | --- |
| `--from-files` | Directory or comma-separated list of dump files (required) |
| `--regions` | Regions that must have an enabled detector; default is the regions in the dumps plus `us-east-1,us-west-2,eu-west-1,eu-central-1` |
| `--only` | Comma-separated check ids to report |
| `--ignore-region` | Regular expression; matching regions are skipped entirely |
| `--expect-org` | Report a standalone detector in an account that should be in an organization |
| `--fail-on` | Gate threshold: `low`, `medium` (default), `high`, `none` |
| `--json` | One JSON object per finding instead of the table |
| `--version` | Print the version |

Exit codes: `0` clean, `1` findings at or above `--fail-on`, `2` usage error.

## File names matter

Dumps are matched by filename: `<verb>.<region>.json`, which is what `examples/collect.sh` writes.

```
dumps/
  list-detectors.eu-west-1.json
  get-detector.eu-west-1.json
  list-members.eu-west-1.json
  get-administrator-account.eu-west-1.json
  list-publishing-destinations.eu-west-1.json
```

Files whose names do not start with a known verb are ignored, so a shared dumps directory is fine. A missing file means "unknown", not "empty": the org checks stay quiet without `list-members`, and `no-finding-export` only fires when `list-publishing-destinations` is actually present. Both the modern `Features` array and the older `DataSources` shape are understood.

## Development

```sh
go vet ./...
go test ./...
```

Fixtures live in `internal/audit/testdata/` (`clean`, `gaps`, `legacy`, `standalone`) and the demo account in `examples/dumps/`. No AWS credentials are needed for anything in this repo.

## License

MIT — see [LICENSE](LICENSE).
