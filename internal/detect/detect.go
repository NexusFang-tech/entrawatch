// Package detect defines the detection framework for ENTRA::WATCH: a Finding,
// the Detector interface every detection implements, and a registry so the
// CLI can run the whole catalog over a batch of sign-in events.
package detect

import (
	"sort"
	"time"

	"github.com/NexusFang-tech/entrawatch/internal/config"
	"github.com/NexusFang-tech/entrawatch/internal/model"
)

// conf holds the active tuning the detectors read. It starts at the zero-tuning
// default; main injects a loaded config via SetConfig before RunAll. Keeping it
// package-level lets detections stay self-registering (each in its own file)
// without threading config through the Detector interface.
var conf = config.Default()

// SetConfig installs tuning for the detectors to read. Call before RunAll.
// A nil config is ignored, so the defaults always remain valid.
func SetConfig(c *config.Config) {
	if c != nil {
		conf = c
	}
}

type Severity int

const (
	Low Severity = iota
	Medium
	High
)

func (s Severity) String() string {
	switch s {
	case High:
		return "HIGH"
	case Medium:
		return "MEDIUM"
	default:
		return "LOW"
	}
}

// Finding is a single detection hit, carrying enough evidence to triage it
// and a MITRE ATT&CK technique ID for coverage reporting.
type Finding struct {
	Detector string    `json:"detector"`
	Title    string    `json:"title"`
	Severity Severity  `json:"severity"`
	User     string    `json:"user"`
	When     time.Time `json:"when"`
	ATTACK   string    `json:"attack"`
	Evidence []string  `json:"evidence"`
}

// Detector is one behavioral detection over a batch of sign-ins.
type Detector interface {
	Name() string
	Run(signins []model.SignIn) []Finding
}

// Registry holds every detector the CLI runs. Detections register themselves
// in their own init(), so adding a detection is a single self-contained file.
var Registry []Detector

func Register(d Detector) { Registry = append(Registry, d) }

// RunAll executes the full catalog and returns findings sorted by severity
// (highest first) then time.
func RunAll(signins []model.SignIn) []Finding {
	var out []Finding
	for _, d := range Registry {
		out = append(out, d.Run(signins)...)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Severity != out[j].Severity {
			return out[i].Severity > out[j].Severity
		}
		return out[i].When.Before(out[j].When)
	})
	return out
}
