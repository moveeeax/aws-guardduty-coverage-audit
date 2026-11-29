package audit

import (
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"text/tabwriter"
)

// WriteTable prints findings as an aligned table, followed by a one-line summary.
func WriteTable(w io.Writer, findings []Finding, regions []string) error {
	if len(findings) == 0 {
		_, err := fmt.Fprintf(w, "No GuardDuty coverage gaps across %d region(s): %s\n",
			len(regions), join(regions))
		return err
	}

	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "SEVERITY\tCHECK\tREGION\tRESOURCE\tDETAIL")
	for _, f := range findings {
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\n", f.Severity, f.Check, f.Region, f.Resource, f.Detail)
	}
	if err := tw.Flush(); err != nil {
		return err
	}

	counts := map[string]int{}
	for _, f := range findings {
		counts[f.Severity]++
	}
	_, err := fmt.Fprintf(w, "\n%d finding(s) across %d region(s): %d high, %d medium, %d low\n",
		len(findings), len(regions), counts[High], counts[Medium], counts[Low])
	return err
}

// WriteJSON prints one JSON object per finding, as an array.
func WriteJSON(w io.Writer, findings []Finding) error {
	if findings == nil {
		findings = []Finding{}
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(findings)
}

func join(s []string) string {
	out := append([]string(nil), s...)
	sort.Strings(out)
	res := ""
	for i, v := range out {
		if i > 0 {
			res += ", "
		}
		res += v
	}
	if res == "" {
		return "none"
	}
	return res
}
