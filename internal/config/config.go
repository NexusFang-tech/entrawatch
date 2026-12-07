// Package config loads optional tuning for ENTRA::WATCH: allowlists that tell
// detections which sign-in origins are known infrastructure (so they don't
// masquerade as a human teleporting across the country) and which service
// accounts are expected to use otherwise-flagged paths. Everything here is
// optional — with no config file, the built-in defaults apply and tuning is a
// no-op, so a clean checkout behaves exactly as before.
package config

import (
	"encoding/json"
	"os"
	"strings"
)

// Config is the tuning surface. All fields are optional; omitted lists simply
// match nothing.
type Config struct {
	// TrustedApps are appDisplayName values that represent server-side or
	// connector sign-ins (cloud services, OAuth clients, web apps) rather than
	// a user's physical device. A sign-in from one of these never anchors an
	// impossible-travel pair, because its IP is the service's, not the user's.
	// e.g. "Contoso Web Portal", "Partner SSO Connector".
	TrustedApps []string `json:"trustedApps"`

	// TrustedAccounts are userPrincipalNames for known automations / service
	// mailboxes (e.g. "svc-scanner@contoso.com"). Findings about them are ANNOTATED,
	// never hidden — a compromised service account is still an incident.
	TrustedAccounts []string `json:"trustedAccounts"`

	// TrustedIPs / TrustedASNs are known infrastructure egress points — your
	// Azure VM, a VPN concentrator, a mail relay. Excluded from impossible-
	// travel geolocation. Add an IP here only once you've confirmed it's yours.
	TrustedIPs  []string `json:"trustedIPs"`
	TrustedASNs []int    `json:"trustedASNs"`

	// ImpossibleTravelInteractiveOnly, when true, only pairs user-interactive
	// sign-ins for impossible travel (token refreshes and background service
	// auth are not a human's location). Left false by default because not every
	// Entra export populates isInteractive, and a missing field would silently
	// filter everything. Turn it on when your export includes the flag.
	ImpossibleTravelInteractiveOnly bool `json:"impossibleTravelInteractiveOnly"`
}

// Default is the zero-tuning baseline used when no config file is supplied.
func Default() *Config {
	return &Config{ImpossibleTravelInteractiveOnly: false}
}

// Load reads a JSON config from path. An empty path or a missing file yields
// Default() with no error (config is optional). A present-but-malformed file is
// an error, so a typo in your allowlist never silently disables tuning.
func Load(path string) (*Config, error) {
	if path == "" {
		return Default(), nil
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return Default(), nil
		}
		return nil, err
	}
	c := Default()
	if err := json.Unmarshal(raw, c); err != nil {
		return nil, err
	}
	return c, nil
}

// IsTrustedApp reports whether appDisplayName is an allowlisted service/connector.
func (c *Config) IsTrustedApp(name string) bool { return containsFold(c.TrustedApps, name) }

// IsTrustedAccount reports whether a UPN is an allowlisted service account.
func (c *Config) IsTrustedAccount(upn string) bool { return containsFold(c.TrustedAccounts, upn) }

// IsTrustedIP reports whether an IP is allowlisted infrastructure egress.
func (c *Config) IsTrustedIP(ip string) bool { return containsFold(c.TrustedIPs, ip) }

// IsTrustedASN reports whether an ASN is allowlisted infrastructure.
func (c *Config) IsTrustedASN(n int) bool {
	for _, a := range c.TrustedASNs {
		if a == n {
			return true
		}
	}
	return false
}

// IsTrustedOrigin reports whether a sign-in's origin — its app, IP, or ASN — is
// known infrastructure that must NOT be treated as the user's physical
// location. This is the single gate impossible-travel uses to drop service legs.
func (c *Config) IsTrustedOrigin(app, ip string, asn int) bool {
	return c.IsTrustedApp(app) || c.IsTrustedIP(ip) || c.IsTrustedASN(asn)
}

func containsFold(list []string, v string) bool {
	v = strings.TrimSpace(v)
	if v == "" {
		return false
	}
	for _, item := range list {
		if strings.EqualFold(strings.TrimSpace(item), v) {
			return true
		}
	}
	return false
}
