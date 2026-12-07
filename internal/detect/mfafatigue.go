package detect

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/NexusFang-tech/entrawatch/internal/model"
)

func init() { Register(MFAFatigue{}) }

// MFAFatigue flags a burst of DENIED MFA challenges for one user in a short
// window — an attacker who already has the password spamming push prompts,
// hoping the user taps "approve" to make it stop. A successful sign-in right
// after the burst means they probably did, so that account is likely owned.
// MITRE ATT&CK: T1621 Multi-Factor Authentication Request Generation.
type MFAFatigue struct{}

const (
	// fatigueMinPrompts is how many denied challenges in the window qualify.
	fatigueMinPrompts = 5
	// fatigueWindow is the burst span, and also how long after a burst a
	// success still counts as "approved under pressure".
	fatigueWindow = 15 * time.Minute
)

// mfaDenialCodes: a strong-auth challenge was issued but not satisfied —
// the user denied it or it timed out. Repeated, this is the fatigue signal.
var mfaDenialCodes = map[int]bool{
	500121: true, // Authentication failed during strong authentication request
}

func (MFAFatigue) Name() string { return "mfa-fatigue" }

type fatigueAgg struct {
	denials   []model.SignIn
	successes []time.Time
}

func (MFAFatigue) Run(signins []model.SignIn) []Finding {
	byUser := map[string]*fatigueAgg{}
	for _, s := range signins {
		u := s.User()
		a := byUser[u]
		if a == nil {
			a = &fatigueAgg{}
			byUser[u] = a
		}
		if s.Status.Succeeded() {
			a.successes = append(a.successes, s.CreatedDateTime)
			continue
		}
		if !mfaDenialCodes[s.Status.ErrorCode] {
			continue
		}
		// A denial from trusted infrastructure isn't a user being targeted.
		if conf.IsTrustedOrigin(s.AppDisplayName, s.IPAddress, s.AutonomousSystemNumber) {
			continue
		}
		a.denials = append(a.denials, s)
	}

	users := make([]string, 0, len(byUser))
	for u := range byUser {
		users = append(users, u)
	}
	sort.Strings(users)

	var out []Finding
	for _, u := range users {
		a := byUser[u]
		if len(a.denials) < fatigueMinPrompts {
			continue
		}
		sort.Slice(a.denials, func(i, j int) bool {
			return a.denials[i].CreatedDateTime.Before(a.denials[j].CreatedDateTime)
		})

		// Sliding window: find the densest burst of denials within fatigueWindow.
		best, bStart, bEnd := 0, 0, 0
		j := 0
		for i := range a.denials {
			if j < i {
				j = i
			}
			for j+1 < len(a.denials) &&
				a.denials[j+1].CreatedDateTime.Sub(a.denials[i].CreatedDateTime) <= fatigueWindow {
				j++
			}
			if cnt := j - i + 1; cnt > best {
				best, bStart, bEnd = cnt, i, j
			}
		}
		if best < fatigueMinPrompts {
			continue
		}

		burst := a.denials[bStart : bEnd+1]
		start, end := burst[0].CreatedDateTime, burst[len(burst)-1].CreatedDateTime

		// Did a sign-in succeed during or just after the burst? (user caved)
		caved := false
		for _, t := range a.successes {
			if !t.Before(start) && t.Sub(end) <= fatigueWindow {
				caved = true
				break
			}
		}

		ev := []string{
			fmt.Sprintf("%d denied MFA prompts within %s", best, end.Sub(start).Round(time.Second)),
			fmt.Sprintf("window: %s → %s", start.Format("2006-01-02 15:04 MST"), end.Format("15:04 MST")),
			fmt.Sprintf("source IP(s): %s", distinctIPs(burst)),
		}
		sev := Medium
		if caved {
			sev = High
			ev = append(ev, "⚠ a sign-in SUCCEEDED in the fatigue window — user likely approved a malicious prompt; treat the account as compromised")
		} else {
			ev = append(ev, "all challenges denied — still rotate the password and review Conditional Access / number-matching")
		}
		out = append(out, Finding{
			Detector: "mfa-fatigue",
			Title:    "MFA fatigue — burst of denied push challenges",
			Severity: sev,
			User:     u,
			When:     end,
			ATTACK:   "T1621",
			Evidence: ev,
		})
	}
	return out
}

// distinctIPs lists the unique, sorted source IPs across a set of sign-ins.
func distinctIPs(evs []model.SignIn) string {
	set := map[string]bool{}
	for _, s := range evs {
		set[ipOr(s.IPAddress)] = true
	}
	ips := make([]string, 0, len(set))
	for ip := range set {
		ips = append(ips, ip)
	}
	sort.Strings(ips)
	return strings.Join(ips, ", ")
}
