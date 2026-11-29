#!/usr/bin/env bash
# Collect the GuardDuty dumps aws-guardduty-coverage-audit reads.
#
# Usage: ./examples/collect.sh dumps eu-west-1 eu-central-1 us-east-1
#
# Everything here is a read-only describe/list call. Regions with no detector
# produce an empty list-detectors dump, which is exactly what the audit wants to
# see — do not delete those files.
set -uo pipefail

outdir=${1:?usage: collect.sh <outdir> <region>...}
shift
regions=("$@")
if [ ${#regions[@]} -eq 0 ]; then
  echo "usage: collect.sh <outdir> <region>..." >&2
  exit 2
fi

mkdir -p "$outdir"

for region in "${regions[@]}"; do
  echo "== $region"
  aws guardduty list-detectors --region "$region" \
    > "$outdir/list-detectors.$region.json" || continue

  detector=$(python3 -c '
import json, sys
ids = json.load(open(sys.argv[1])).get("DetectorIds") or []
print(ids[0] if ids else "")' "$outdir/list-detectors.$region.json")

  if [ -z "$detector" ]; then
    echo "   no detector"
    continue
  fi

  aws guardduty get-detector --region "$region" --detector-id "$detector" \
    > "$outdir/get-detector.$region.json"
  aws guardduty list-publishing-destinations --region "$region" --detector-id "$detector" \
    > "$outdir/list-publishing-destinations.$region.json"

  # These two fail on an account that is not part of an organization. That is
  # fine: a missing file means "unknown" and the org checks stay quiet.
  aws guardduty list-members --region "$region" --detector-id "$detector" \
    > "$outdir/list-members.$region.json" 2>/dev/null \
    || rm -f "$outdir/list-members.$region.json"
  aws guardduty get-administrator-account --region "$region" --detector-id "$detector" \
    > "$outdir/get-administrator-account.$region.json" 2>/dev/null \
    || rm -f "$outdir/get-administrator-account.$region.json"
done

echo
echo "dumps in $outdir:"
ls -1 "$outdir"
