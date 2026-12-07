package detect

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/NexusFang-tech/entrawatch/internal/model"
)

func init() { Register(PasswordSpray{}) }

// PasswordSpray flags a single source IP that fails credential auth against
// many DISTINCT users — the breadth signature of a spray (a few guesses each
// across many accounts, staying under per-account lockout), as opposed to
// brute force (many guesses against one account). If that same IP also
// succeeded on one of the users it was guessing, the spray landed.
// MITRE ATT&CK: T1110.003 Brute Force: Password Spraying.
type PasswordSpray struct{}

// sprayMinUsers is how many distinct users one IP must fail against to qualify.
// Tunable; kept a named constant so the threshold is obvious in one place.
const sprayMinUsers = 5

// credentialFailureCodes are Entra errorCodes that mean a real credential
// guess failed (as opposed to a policy/MFA block, which isn't a guess).
var credentialFailureCodes = map[int]bool{
	50126: true, // Invalid username or password
	50053: true, // Account locked — the spray tripped lockout, still an attempt
}

func (PasswordSpray) Name() string { return "password-spray" }

type sprayAgg struct {
	failedUsers map[string]bool
	okUsers     map[string]bool // users this IP ALSO succeeded on
	attempts    int
	first, last time.Time
}

func (PasswordSpray) Run(signins []model.SignIn) []Finding {
	byIP := map[string]*sprayAgg{}
	for _, s := range signins {
		ip := s.IPAddress
		if ip == "" {
			continue
		}
		// Known infrastructure egress (corporate NAT, VPN) shares one IP across
		// many users and will show benign failures — don't call that a spray.
		if conf.IsTrustedIP(ip) || conf.IsTrustedASN(s.AutonomousSystemNumber) {
			continue
		}
		a := byIP[ip]
		if a == nil {
			a = &sprayAgg{failedUsers: map[string]bool{}, okUsers: map[string]bool{}}
			byIP[ip] = a
		}
		if s.Status.Succeeded() {
			a.okUsers[s.User()] = true
			continue
		}
		if !credentialFailureCodes[s.Status.ErrorCode] {
			continue
		}
		a.failedUsers[s.User()] = true
		a.attempts++
		if a.first.IsZero() || s.CreatedDateTime.Before(a.first) {
			a.first = s.CreatedDateTime
		}
		if s.CreatedDateTime.After(a.last) {
			a.last = s.CreatedDateTime
		}
	}

	// Deterministic output: evaluate IPs in sorted order.
	ips := make([]string, 0, len(byIP))
	for ip := range byIP {
		ips = append(ips, ip)
	}
	sort.Strings(ips)

	var out []Finding
	for _, ip := range ips {
		a := byIP[ip]
		if len(a.failedUsers) < sprayMinUsers {
			continue
		}
		// A spray source is mostly failures. If an IP succeeds for MORE users
		// than it fails on, it's almost certainly a shared gateway, not a spray.
		if len(a.failedUsers) <= len(a.okUsers) {
			continue
		}

		// Did the spray land? (failed then succeeded on the same user, same IP)
		var landed []string
		for u := range a.okUsers {
			if a.failedUsers[u] {
				landed = append(landed, u)
			}
		}
		sort.Strings(landed)

		sev := Medium
		ev := []string{
			fmt.Sprintf("source IP %s failed against %d distinct users (%d attempts)", ip, len(a.failedUsers), a.attempts),
			fmt.Sprintf("window: %s → %s", a.first.Format("2006-01-02 15:04 MST"), a.last.Format("15:04 MST")),
			fmt.Sprintf("targeted (sample): %s", sampleUsers(a.failedUsers, 6)),
		}
		if len(landed) > 0 {
			sev = High
			ev = append(ev, fmt.Sprintf("⚠ SPRAY LANDED — same IP later succeeded for: %s — treat as compromised", strings.Join(landed, ", ")))
		} else {
			ev = append(ev, "no success from this IP yet — block the source and confirm no account cracked")
		}
		out = append(out, Finding{
			Detector: "password-spray",
			Title:    "Password spray from a single source",
			Severity: sev,
			User:     ip, // the actor here is the source IP, not one principal
			When:     a.last,
			ATTACK:   "T1110.003",
			Evidence: ev,
		})
	}
	return out
}

// sampleUsers returns up to n users from a set, sorted, as a readable string.
func sampleUsers(set map[string]bool, n int) string {
	us := make([]string, 0, len(set))
	for u := range set {
		us = append(us, u)
	}
	sort.Strings(us)
	if len(us) > n {
		return strings.Join(us[:n], ", ") + fmt.Sprintf(", +%d more", len(us)-n)
	}
	return strings.Join(us, ", ")
}
