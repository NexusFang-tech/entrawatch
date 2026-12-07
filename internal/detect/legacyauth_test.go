package detect

import (
	"strings"
	"testing"

	"github.com/NexusFang-tech/entrawatch/internal/config"
	"github.com/NexusFang-tech/entrawatch/internal/model"
)

func TestLegacyAuth_HighOnSingleFactor(t *testing.T) {
	reset()
	s := []model.SignIn{{
		UserPrincipalName: "b@x", AppDisplayName: "Office 365 Exchange Online",
		ClientAppUsed: "IMAP4", CreatedDateTime: t0,
		Status: model.Status{ErrorCode: 0}, AuthenticationRequirement: "singleFactorAuthentication",
	}}
	f := LegacyAuth{}.Run(s)
	if len(f) != 1 || f[0].Severity != High || f[0].ATTACK != "T1078.004" {
		t.Fatalf("want 1 High T1078.004, got %+v", f)
	}
}

func TestLegacyAuth_AnnotatesTrustedAccount(t *testing.T) {
	SetConfig(&config.Config{TrustedAccounts: []string{"scans@x"}})
	defer reset()
	s := []model.SignIn{{
		UserPrincipalName: "scans@x", AppDisplayName: "Office 365 Exchange Online",
		ClientAppUsed: "Authenticated SMTP", CreatedDateTime: t0,
		Status: model.Status{ErrorCode: 0}, AuthenticationRequirement: "singleFactorAuthentication",
	}}
	f := LegacyAuth{}.Run(s)
	if len(f) != 1 {
		t.Fatalf("want 1 finding (annotated, not hidden), got %d", len(f))
	}
	noted := false
	for _, e := range f[0].Evidence {
		if strings.Contains(e, "known service account") {
			noted = true
		}
	}
	if !noted {
		t.Fatalf("trusted account should be annotated, evidence: %v", f[0].Evidence)
	}
}

func TestLegacyAuth_IgnoresModernAuth(t *testing.T) {
	reset()
	s := []model.SignIn{{
		UserPrincipalName: "c@x", ClientAppUsed: "Browser", CreatedDateTime: t0,
		Status: model.Status{ErrorCode: 0},
	}}
	if f := (LegacyAuth{}).Run(s); len(f) != 0 {
		t.Fatalf("modern auth should not fire, got %d", len(f))
	}
}
