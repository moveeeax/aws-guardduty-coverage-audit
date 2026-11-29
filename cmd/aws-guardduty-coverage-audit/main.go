package main

import (
	"flag"
	"fmt"
	"io"
	"os"
	"regexp"
	"strings"

	"github.com/moveeeax/aws-guardduty-coverage-audit/internal/audit"
)

// version is the released version, overridable at build time with
// -ldflags "-X main.version=...".
var version = "0.1.0"

const (
	exitClean    = 0
	exitFindings = 1
	exitUsage    = 2
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("aws-guardduty-coverage-audit", flag.ContinueOnError)
	fs.SetOutput(stderr)

	var (
		fromFiles    = fs.String("from-files", "", "directory or comma-separated list of GuardDuty JSON dumps (required)")
		regions      = fs.String("regions", "", "comma-separated regions that must have an enabled detector (default: regions in the dumps plus "+strings.Join(audit.CommonRegions, ",")+")")
		only         = fs.String("only", "", "comma-separated checks to report: "+strings.Join(audit.Checks, ","))
		ignoreRegion = fs.String("ignore-region", "", "regular expression; matching regions are skipped")
		expectOrg    = fs.Bool("expect-org", false, "report a detector that is neither an organization administrator nor a member")
		failOn       = fs.String("fail-on", audit.Medium, "exit 1 when a finding at or above this severity exists: low, medium, high, none")
		asJSON       = fs.Bool("json", false, "emit findings as JSON instead of a table")
		showVersion  = fs.Bool("version", false, "print the version and exit")
	)

	fs.Usage = func() {
		fmt.Fprintf(stderr, "aws-guardduty-coverage-audit — find the regions, protection plans and member accounts GuardDuty is not covering.\n\n")
		fmt.Fprintf(stderr, "Usage:\n  aws-guardduty-coverage-audit --from-files <dir|files> [flags]\n\nFlags:\n")
		fs.PrintDefaults()
		fmt.Fprintf(stderr, "\nExit codes:\n  0  no findings at or above --fail-on\n  1  findings at or above --fail-on\n  2  usage error\n")
	}

	if err := fs.Parse(args); err != nil {
		return exitUsage
	}
	if *showVersion {
		fmt.Fprintf(stdout, "aws-guardduty-coverage-audit %s\n", version)
		return exitClean
	}
	if strings.TrimSpace(*fromFiles) == "" {
		fmt.Fprintln(stderr, "error: --from-files is required")
		fs.Usage()
		return exitUsage
	}

	if *failOn != "none" && audit.SeverityRank(*failOn) == 0 {
		fmt.Fprintf(stderr, "error: --fail-on %q: want one of low, medium, high, none\n", *failOn)
		return exitUsage
	}

	opt := audit.Options{ExpectOrg: *expectOrg}

	if list := splitList(*regions); len(list) > 0 {
		opt.Regions = list
	}

	if list := splitList(*only); len(list) > 0 {
		opt.Only = map[string]bool{}
		for _, c := range list {
			if !validCheck(c) {
				fmt.Fprintf(stderr, "error: --only %q: want one of %s\n", c, strings.Join(audit.Checks, ", "))
				return exitUsage
			}
			opt.Only[c] = true
		}
	}

	if *ignoreRegion != "" {
		re, err := regexp.Compile(*ignoreRegion)
		if err != nil {
			fmt.Fprintf(stderr, "error: --ignore-region: %v\n", err)
			return exitUsage
		}
		opt.IgnoreRegion = re
	}

	dumps, err := audit.Load(splitList(*fromFiles))
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return exitUsage
	}

	findings := audit.Audit(dumps, opt)

	if *asJSON {
		err = audit.WriteJSON(stdout, findings)
	} else {
		err = audit.WriteTable(stdout, findings, dumps.AuditedRegions(opt))
	}
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return exitUsage
	}

	if audit.Gate(findings, *failOn) {
		return exitFindings
	}
	return exitClean
}

func splitList(s string) []string {
	var out []string
	for _, part := range strings.Split(s, ",") {
		if p := strings.TrimSpace(part); p != "" {
			out = append(out, p)
		}
	}
	return out
}

func validCheck(c string) bool {
	for _, k := range audit.Checks {
		if k == c {
			return true
		}
	}
	return false
}
