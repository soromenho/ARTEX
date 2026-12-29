// Package report renders a deliverable Markdown report from the exploration
// graph: assessment facts, confirmed findings and coverage (docs §15 P5).
package report

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
)

// Input bundles what the report needs.
type Input struct {
	Title       string
	Goal        string
	GeneratedAt time.Time
	AssetCounts map[string]int
	Facts       []*db.Node
	Findings    []*db.Node
	Coverage    *db.CoverageLedger // nil when the task's coverage feature is off

	// Quality carries the standalone findings-row data (poe level, verification
	// state, the two attestations, both evidence versions and the reporter-written
	// body) keyed by finding node id, from the report's single quality lookup. The
	// exploration node payload has none of it; without this map every finding would
	// render as an unqualified claim.
	//
	// Three states, deliberately distinct: an empty but non-nil map means the task
	// has no standalone rows (nothing was assessed); a nil map means the lookup
	// failed, which says nothing about the findings themselves; an entry means the
	// row exists. Collapsing failure into absence would turn a database error into a
	// statement about the finding.
	Quality map[int64]db.FindingQuality
}

// reportMaxGaps caps the coverage gap list of the report; the rest is counted.
const reportMaxGaps = 200

type findingView struct {
	VulnClass string
	Name      string
	Severity  string
	Summary   string
	PoC       string
	Status    string  // triage label mirrored onto the node ("" when never triaged)
	Q         Quality // proof-strength fields grafted from the standalone row
}

type factView struct {
	ID               int64
	Outcome          string
	Summary          string
	Detail           string
	Evidence         string
	Confidence       string
	Source           string
	TestDimension    string
	Checkpoint       string
	RevisitCondition string
}

func parseFact(n *db.Node) factView {
	var p struct {
		Outcome          string `json:"outcome"`
		Summary          string `json:"summary"`
		Detail           string `json:"detail"`
		Evidence         string `json:"evidence"`
		Confidence       string `json:"confidence"`
		Source           string `json:"source"`
		TestDimension    string `json:"test_dimension"`
		Checkpoint       string `json:"checkpoint"`
		RevisitCondition string `json:"revisit_condition"`
	}
	_ = json.Unmarshal(n.Payload, &p)
	return factView{
		ID: n.ID, Outcome: strings.ToLower(strings.TrimSpace(p.Outcome)),
		Summary: strings.TrimSpace(p.Summary), Detail: strings.TrimSpace(p.Detail),
		Evidence: strings.TrimSpace(p.Evidence), Confidence: strings.TrimSpace(p.Confidence),
		Source: strings.TrimSpace(p.Source), TestDimension: strings.TrimSpace(p.TestDimension),
		Checkpoint: strings.TrimSpace(p.Checkpoint), RevisitCondition: strings.TrimSpace(p.RevisitCondition),
	}
}

func reportFacts(nodes []*db.Node) (observed, negative, unresolved []factView) {
	for _, n := range nodes {
		if n == nil || n.State == "origin" {
			continue
		}
		f := parseFact(n)
		if f.Summary == "" && f.Detail == "" && f.Evidence == "" && f.Checkpoint == "" {
			continue
		}
		switch f.Outcome {
		case "negative":
			negative = append(negative, f)
		case "blocked", "incomplete":
			unresolved = append(unresolved, f)
		default:
			observed = append(observed, f)
		}
	}
	byID := func(items []factView) {
		sort.SliceStable(items, func(i, j int) bool { return items[i].ID < items[j].ID })
	}
	byID(observed)
	byID(negative)
	byID(unresolved)
	return observed, negative, unresolved
}

func renderFactSection(b *strings.Builder, title string, facts []factView) {
	if len(facts) == 0 {
		return
	}
	fmt.Fprintf(b, "## %s\n\n", title)
	for _, f := range facts {
		label := nz(f.Outcome, "recorded")
		fmt.Fprintf(b, "### Fact #%d — %s\n\n", f.ID, label)
		if f.Summary != "" {
			fmt.Fprintf(b, "%s\n\n", f.Summary)
		}
		if f.Confidence != "" {
			fmt.Fprintf(b, "- **Confidence**: %s\n", f.Confidence)
		}
		if f.Source != "" {
			fmt.Fprintf(b, "- **Source**: %s\n", f.Source)
		}
		if f.TestDimension != "" {
			fmt.Fprintf(b, "- **Test dimension**: %s\n", f.TestDimension)
		}
		if f.Confidence != "" || f.Source != "" || f.TestDimension != "" {
			b.WriteString("\n")
		}
		if f.Evidence != "" {
			fmt.Fprintf(b, "**Evidence:**\n\n%s\n", fencedBlock(f.Evidence))
		}
		if f.Detail != "" {
			fmt.Fprintf(b, "**Details:**\n\n%s\n\n", f.Detail)
		}
		if f.Checkpoint != "" {
			fmt.Fprintf(b, "**Checkpoint / remaining work:**\n\n%s\n\n", f.Checkpoint)
		}
		if f.RevisitCondition != "" {
			fmt.Fprintf(b, "**Revisit condition:**\n\n%s\n\n", f.RevisitCondition)
		}
	}
}

func parseFinding(n *db.Node) findingView {
	var p struct {
		VulnClass string `json:"vulnclass"`
		Name      string `json:"name"`
		Severity  string `json:"severity"`
		Summary   string `json:"summary"`
		Status    string `json:"status"`
		Evidence  struct {
			PoC string `json:"poc"`
		} `json:"evidence"`
	}
	_ = json.Unmarshal(n.Payload, &p)
	return findingView{VulnClass: p.VulnClass, Name: p.Name, Severity: p.Severity, Summary: p.Summary, PoC: p.Evidence.PoC, Status: p.Status}
}

var sevRank = map[string]int{"critical": 0, "high": 1, "medium": 2, "low": 3}

// severityRank orders a severity for the report and the exports: critical
// first, then high, medium and low. Anything else (empty, "info", a free-text
// label the model wrote) goes after low, as the findings list orders it in SQL.
func severityRank(s string) int {
	if r, ok := sevRank[strings.ToLower(strings.TrimSpace(s))]; ok {
		return r
	}
	return len(sevRank)
}

// Markdown renders the report.
func Markdown(in Input) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# Penetration Test Report — %s\n\n", nz(in.Title, "Unnamed task"))
	fmt.Fprintf(&b, "- **Task goal**: %s\n", nz(in.Goal, "(unspecified)"))
	fmt.Fprintf(&b, "- **Generated at**: %s\n\n", in.GeneratedAt.Format("2006-01-02 15:04:05"))

	observedFacts, negativeFacts, unresolvedFacts := reportFacts(in.Facts)

	// A finding triaged as false positive, duplicate or ignored is not a
	// vulnerability of this task (the same rule as findings_total and goal
	// proof), so the deliverable neither counts nor lists it.
	fs := make([]findingView, 0, len(in.Findings))
	excluded := 0
	for _, n := range in.Findings {
		v := parseFinding(n)
		v.Q = qualityFromRows(n.ID, in.Quality)
		status := v.Status
		// getReport reads the standalone rows after the nodes. A triage edit
		// between those reads leaves the node snapshot's status out of date.
		if row, ok := in.Quality[n.ID]; ok && strings.TrimSpace(row.Status) != "" {
			status = row.Status
		}
		if db.FindingStatusInvalidatesGoal(status) {
			excluded++
			continue
		}
		fs = append(fs, v)
	}

	// summary
	fmt.Fprintf(&b, "## Summary\n\n")
	fmt.Fprintf(&b, "- Confirmed findings: **%d**\n", len(fs))
	fmt.Fprintf(&b, "- Recorded assessment facts: **%d**\n", len(observedFacts)+len(negativeFacts)+len(unresolvedFacts))
	if len(unresolvedFacts) > 0 {
		fmt.Fprintf(&b, "- Inconclusive or blocked facts: **%d**\n", len(unresolvedFacts))
	}
	if excluded > 0 {
		fmt.Fprintf(&b, "- Left out after triage (false positive, duplicate or ignored): %d\n", excluded)
	}
	fmt.Fprintf(&b, "- Assets: ")
	var types []string
	for t := range in.AssetCounts {
		types = append(types, t)
	}
	sort.Strings(types)
	for i, t := range types {
		if i > 0 {
			b.WriteString(", ")
		}
		fmt.Fprintf(&b, "%s %d", t, in.AssetCounts[t])
	}
	b.WriteString("\n\n")

	// findings
	fmt.Fprintf(&b, "## Findings\n\n")
	if len(fs) == 0 {
		b.WriteString("_No vulnerabilities confirmed this time._\n\n")
	} else {
		sort.SliceStable(fs, func(i, j int) bool { return severityRank(fs[i].Severity) < severityRank(fs[j].Severity) })
		for i, f := range fs {
			fmt.Fprintf(&b, "### %d. [%s] %s\n\n", i+1, strings.ToUpper(nz(f.Severity, "info")), nz(f.Name, nz(f.VulnClass, "Uncategorized")))
			fmt.Fprintf(&b, "%s\n\n", nz(f.Summary, ""))
			b.WriteString(qualityBullets(f.Q, true)) // honest proof strength, including its gaps
			if f.PoC != "" {
				fmt.Fprintf(&b, "**PoC / Evidence:**\n\n%s\n", fencedBlock(f.PoC))
			}
			b.WriteString(qualityNarrative(f.Q)) // why it holds / what failed, only when written
			// The same warning, from the same helper, that the findings export prints: a
			// report written against older evidence is stale on both surfaces or on neither.
			b.WriteString(staleReportNotice(f.Q.ReportStale()))
			b.WriteString(detailedReport(f.Q.Report, "**Detailed report:**"))
		}
	}

	renderFactSection(&b, "Observed facts and test results", observedFacts)
	renderFactSection(&b, "Validated non-findings", negativeFacts)
	renderFactSection(&b, "Inconclusive checks and follow-up", unresolvedFacts)

	if c := in.Coverage; c != nil {
		fmt.Fprintf(&b, "## Coverage gaps\n\n")
		if len(unresolvedFacts) > 0 {
			fmt.Fprintf(&b, "- **Assessment caveat**: %d recorded fact(s) remain inconclusive or blocked; coverage must not be interpreted as clean or complete until they are resolved.\n", len(unresolvedFacts))
		}
		if c.Completeness != nil {
			fmt.Fprintf(&b, "- **Completeness**: %s. %s\n", c.Completeness.State, c.Completeness.Caveat)
		}
		fmt.Fprintf(&b, "- Ledger entries: %d, open gaps: %d\n", len(c.Entries), len(c.Gaps))
		for i, g := range c.Gaps {
			if i == reportMaxGaps {
				fmt.Fprintf(&b, "- and %d more (see the coverage API)\n", len(c.Gaps)-reportMaxGaps)
				break
			}
			fmt.Fprintf(&b, "- %s\n", g)
		}
		b.WriteString("\n")
	}

	return b.String()
}

func nz(s, d string) string {
	if strings.TrimSpace(s) == "" {
		return d
	}
	return s
}
