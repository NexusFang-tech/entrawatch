// Package report renders a self-contained HTML dashboard from a detection run:
// summary tiles, a MITRE ATT&CK coverage heatmap, and the findings list. The
// output is a single file with inline CSS (no external assets beyond web
// fonts), so it opens anywhere and is easy to share or screenshot.
package report

import (
	_ "embed"
	"html/template"
	"io"

	"github.com/NexusFang-tech/entrawatch/internal/detect"
)

//go:embed report.html.tmpl
var tmplSrc string

var tmpl = template.Must(template.New("report").Parse(tmplSrc))

// Meta carries run context for the report header.
type Meta struct {
	Source    string
	Generated string
	SignIns   int
	Detectors int
}

// technique is one ATT&CK cell the tool targets. Implemented=false entries are
// on the roadmap and render dimmed ("planned") so the heatmap shows both what's
// covered and what's coming.
type technique struct {
	ID, Name, Tactic string
	Implemented      bool
}

// attackCatalog is ENTRA::WATCH's ATT&CK coverage. Add a row when you add a
// detection (or plan one) and the heatmap updates automatically.
var attackCatalog = []technique{
	{"T1078", "Valid Accounts", "Initial Access", true},
	{"T1078.004", "Cloud Accounts", "Initial Access", true},
	{"T1110.003", "Password Spraying", "Credential Access", true},
	{"T1621", "MFA Request Generation", "Credential Access", true},
	{"T1528", "Steal App Access Token", "Credential Access", false},
	{"T1098.005", "Device Registration", "Persistence", false},
}

// tacticOrder fixes the column order of the heatmap (ATT&CK kill-chain order).
var tacticOrder = []string{"Initial Access", "Credential Access", "Persistence"}

type cell struct {
	ID, Name, State string
	Count           int
}

type tacticCol struct {
	Name  string
	Cells []cell
}

type findingView struct {
	Sev, SevClass, Title, ATTACK, User, When string
	Evidence                                 []string
}

type data struct {
	Meta                  Meta
	Total, High, Med, Low int
	Covered, Planned      int
	Tactics               []tacticCol
	Findings              []findingView
}

// HTML renders the dashboard for a run to w.
func HTML(w io.Writer, meta Meta, findings []detect.Finding) error {
	counts := map[string]int{} // ATT&CK technique ID -> findings in this run
	d := data{Meta: meta, Total: len(findings)}

	for _, f := range findings {
		counts[f.ATTACK]++
		switch f.Severity {
		case detect.High:
			d.High++
		case detect.Medium:
			d.Med++
		default:
			d.Low++
		}
		d.Findings = append(d.Findings, findingView{
			Sev:      f.Severity.String(),
			SevClass: sevClass(f.Severity),
			Title:    f.Title,
			ATTACK:   f.ATTACK,
			User:     f.User,
			When:     f.When.Format("2006-01-02 15:04 MST"),
			Evidence: f.Evidence,
		})
	}

	for _, name := range tacticOrder {
		col := tacticCol{Name: name}
		for _, t := range attackCatalog {
			if t.Tactic != name {
				continue
			}
			c := cell{ID: t.ID, Name: t.Name, Count: counts[t.ID]}
			switch {
			case !t.Implemented:
				c.State = "planned"
				d.Planned++
			case c.Count > 0:
				c.State = "hot"
				d.Covered++
			default:
				c.State = "clean"
				d.Covered++
			}
			col.Cells = append(col.Cells, c)
		}
		d.Tactics = append(d.Tactics, col)
	}

	return tmpl.Execute(w, d)
}

func sevClass(s detect.Severity) string {
	switch s {
	case detect.High:
		return "sev-high"
	case detect.Medium:
		return "sev-med"
	default:
		return "sev-low"
	}
}
