package detect

import (
	"fmt"
	"strings"

	"github.com/NexusFang-tech/entrawatch/internal/model"
)

func init() { Register(LegacyAuth{}) }

// LegacyAuth flags successful sign-ins over legacy authentication protocols.
// Legacy protocols (IMAP/POP/SMTP/MAPI/EAS and friends) don't support modern
// auth and are the classic way attackers bypass MFA. A *successful* one is
// both a posture gap and a likely-abused path.
// MITRE ATT&CK: T1078.004 Valid Accounts: Cloud Accounts.
type LegacyAuth struct{}

// legacyClients are the clientAppUsed values Microsoft classifies as legacy.
var legacyClients = map[string]bool{
	"IMAP4":                    true,
	"POP3":                     true,
	"SMTP":                     true,
	"Authenticated SMTP":       true,
	"MAPI Over HTTP":           true,
	"Exchange ActiveSync":      true,
	"Exchange Web Services":    true,
	"AutoDiscover":             true,
	"Offline Address Book":     true,
	"Outlook Anywhere (RPC over HTTP)": true,
	"Other clients":            true,
}

func (LegacyAuth) Name() string { return "legacy-auth" }

func (LegacyAuth) Run(signins []model.SignIn) []Finding {
	var out []Finding
	for _, s := range signins {
		if !s.Status.Succeeded() || !legacyClients[s.ClientAppUsed] {
			continue
		}
		sev := Medium
		// Single-factor legacy success = MFA was never enforced on this path.
		if strings.EqualFold(s.AuthenticationRequirement, "singleFactorAuthentication") {
			sev = High
		}
		ev := []string{
			fmt.Sprintf("client: %q", s.ClientAppUsed),
			fmt.Sprintf("auth requirement: %s", orNA(s.AuthenticationRequirement)),
			fmt.Sprintf("from %s (%s)", s.Location.Label(), ipOr(s.IPAddress)),
			fmt.Sprintf("app: %q", s.AppDisplayName),
		}
		// Annotate — never hide — known service accounts/origins. A compromised
		// service account over SMTP AUTH is still an incident; the note just
		// tells the analyst this is a known automation to confirm, then remediate.
		if conf.IsTrustedAccount(s.User()) ||
			conf.IsTrustedOrigin(s.AppDisplayName, s.IPAddress, s.AutonomousSystemNumber) {
			ev = append(ev, "note: known service account/origin (allowlist) — confirm still needed, then disable SMTP AUTH / enforce an authentication policy")
		}
		out = append(out, Finding{
			Detector: "legacy-auth",
			Title:    "Successful sign-in over legacy auth (MFA-bypass path)",
			Severity: sev,
			User:     s.User(),
			When:     s.CreatedDateTime,
			ATTACK:   "T1078.004",
			Evidence: ev,
		})
	}
	return out
}

func orNA(s string) string {
	if s == "" {
		return "n/a"
	}
	return s
}
