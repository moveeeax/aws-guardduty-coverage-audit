package audit

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

// regionPattern matches an AWS region as it appears in a dump filename:
// eu-west-1, ap-southeast-2, us-gov-east-1.
var regionPattern = regexp.MustCompile(`^[a-z]{2}(-[a-z]+)+-[0-9]$`)

// knownVerbs maps the dump filename prefix to the loader for that shape. Dump
// files are named `<verb>.<region>.json`, which is what the README's collection
// loop produces.
var knownVerbs = []string{
	"list-detectors",
	"get-detector",
	"list-members",
	"get-administrator-account",
	"list-publishing-destinations",
}

func sortStrings(s []string) { sort.Strings(s) }

// Load reads dump files from the given paths. A path may be a directory (scanned
// one level deep) or a single JSON file. Files whose names do not start with a
// known GuardDuty verb are ignored, so pointing at a dumps directory that also
// holds unrelated output is fine.
func Load(paths []string) (*Dumps, error) {
	files, err := expand(paths)
	if err != nil {
		return nil, err
	}
	d := &Dumps{Regions: map[string]*RegionDump{}}
	matched := 0
	for _, f := range files {
		verb, region, ok := classify(f)
		if !ok {
			continue
		}
		if region == "" {
			return nil, fmt.Errorf("%s: no region in filename, expected %s.<region>.json", f, verb)
		}
		matched++
		if err := d.read(verb, region, f); err != nil {
			return nil, err
		}
	}
	if matched == 0 {
		return nil, fmt.Errorf("no GuardDuty dump files found in %s (expected names like list-detectors.eu-west-1.json)", strings.Join(paths, ", "))
	}
	return d, nil
}

func expand(paths []string) ([]string, error) {
	var out []string
	for _, p := range paths {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		info, err := os.Stat(p)
		if err != nil {
			return nil, err
		}
		if !info.IsDir() {
			out = append(out, p)
			continue
		}
		entries, err := os.ReadDir(p)
		if err != nil {
			return nil, err
		}
		for _, e := range entries {
			if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") {
				continue
			}
			out = append(out, filepath.Join(p, e.Name()))
		}
	}
	sort.Strings(out)
	return out, nil
}

// classify splits `get-detector.eu-west-1.json` into its verb and region.
func classify(path string) (verb, region string, ok bool) {
	name := strings.TrimSuffix(filepath.Base(path), ".json")
	for _, v := range knownVerbs {
		if name == v {
			return v, "", true
		}
		if !strings.HasPrefix(name, v+".") {
			continue
		}
		rest := strings.TrimPrefix(name, v+".")
		if regionPattern.MatchString(rest) {
			return v, rest, true
		}
		return v, "", true
	}
	return "", "", false
}

func (d *Dumps) region(name string) *RegionDump {
	r, ok := d.Regions[name]
	if !ok {
		r = &RegionDump{Region: name}
		d.Regions[name] = r
	}
	return r
}

func (d *Dumps) read(verb, region, path string) error {
	raw, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	r := d.region(region)
	switch verb {
	case "list-detectors":
		var v ListDetectors
		if err := decode(path, raw, &v); err != nil {
			return err
		}
		r.HasListDetectors = true
		r.DetectorIDs = v.DetectorIDs
	case "get-detector":
		var v Detector
		if err := decode(path, raw, &v); err != nil {
			return err
		}
		r.Detector = &v
	case "list-members":
		var v ListMembers
		if err := decode(path, raw, &v); err != nil {
			return err
		}
		r.HasListMembers = true
		r.Members = v.Members
	case "get-administrator-account":
		var v GetAdministratorAccount
		if err := decode(path, raw, &v); err != nil {
			return err
		}
		r.Administrator = v.Administrator
	case "list-publishing-destinations":
		var v ListPublishingDestinations
		if err := decode(path, raw, &v); err != nil {
			return err
		}
		r.HasDestinations = true
		r.Destinations = v.Destinations
	}
	return nil
}

func decode(path string, raw []byte, into any) error {
	if err := json.Unmarshal(raw, into); err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	return nil
}
