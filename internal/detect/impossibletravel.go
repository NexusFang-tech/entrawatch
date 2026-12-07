package detect

import (
	"fmt"
	"math"
	"sort"

	"github.com/NexusFang-tech/entrawatch/internal/model"
)

func init() { Register(ImpossibleTravel{}) }

// ImpossibleTravel flags two successful sign-ins for the same user whose
// locations are too far apart for the time between them — i.e. the implied
// travel speed exceeds what a commercial flight (plus airport time) allows.
// MITRE ATT&CK: T1078 Valid Accounts.
type ImpossibleTravel struct{}

// maxFeasibleKMH is the sustained ground speed ceiling. Commercial jets cruise
// ~900 km/h, but door-to-door (security, taxi, boarding) the *average* over a
// gap of a few hours stays well under that. 900 keeps us to near-certain hits.
const maxFeasibleKMH = 900.0

// minKM ignores pairs closer than this — city-level geolocation jitter.
const minKM = 300.0

func (ImpossibleTravel) Name() string { return "impossible-travel" }

func (ImpossibleTravel) Run(signins []model.SignIn) []Finding {
	byUser := map[string][]model.SignIn{}
	for _, s := range signins {
		if !s.Status.Succeeded() || !s.Location.GeoCoordinates.HasFix() {
			continue
		}
		// A trusted origin (cloud service, connector, VPN/datacenter egress) is
		// not the user's physical location — drop it so it can't anchor a pair.
		// This is what kills the "my own admin account teleported" false
		// positive when a connector or web app signs in from a datacenter IP.
		if conf.IsTrustedOrigin(s.AppDisplayName, s.IPAddress, s.AutonomousSystemNumber) {
			continue
		}
		// Optionally require user-interactive sign-ins only (background token
		// refreshes aren't a human's location). Off by default; see config.
		if conf.ImpossibleTravelInteractiveOnly && !s.IsInteractive {
			continue
		}
		byUser[s.User()] = append(byUser[s.User()], s)
	}
	var out []Finding
	for user, evs := range byUser {
		sort.Slice(evs, func(i, j int) bool { return evs[i].CreatedDateTime.Before(evs[j].CreatedDateTime) })
		for i := 1; i < len(evs); i++ {
			a, b := evs[i-1], evs[i]
			// Same source IP = the user didn't move. Geo-IP databases often
			// resolve one IP to different cities across records, which would
			// otherwise read as instantaneous (infinite-speed) travel.
			if a.IPAddress != "" && a.IPAddress == b.IPAddress {
				continue
			}
			km := haversineKM(a.Location.GeoCoordinates, b.Location.GeoCoordinates)
			if km < minKM {
				continue
			}
			hours := b.CreatedDateTime.Sub(a.CreatedDateTime).Hours()
			if hours <= 0 {
				continue
			}
			speed := km / hours
			if speed <= maxFeasibleKMH {
				continue
			}
			out = append(out, Finding{
				Detector: "impossible-travel",
				Title:    "Impossible travel between sign-ins",
				Severity: High,
				User:     user,
				When:     b.CreatedDateTime,
				ATTACK:   "T1078",
				Evidence: []string{
					fmt.Sprintf("%s from %s (%s)", a.CreatedDateTime.Format("2006-01-02 15:04 MST"), a.Location.Label(), ipOr(a.IPAddress)),
					fmt.Sprintf("%s from %s (%s)", b.CreatedDateTime.Format("2006-01-02 15:04 MST"), b.Location.Label(), ipOr(b.IPAddress)),
					fmt.Sprintf("%.0f km in %.1f h = %.0f km/h implied (ceiling %.0f)", km, hours, speed, maxFeasibleKMH),
					fmt.Sprintf("apps: %q then %q", a.AppDisplayName, b.AppDisplayName),
				},
			})
		}
	}
	return out
}

func ipOr(ip string) string {
	if ip == "" {
		return "no IP"
	}
	return ip
}

func haversineKM(a, b model.GeoCoordinates) float64 {
	const r = 6371.0 // mean Earth radius, km
	la1, la2 := rad(a.Latitude), rad(b.Latitude)
	dLa := rad(b.Latitude - a.Latitude)
	dLo := rad(b.Longitude - a.Longitude)
	h := math.Sin(dLa/2)*math.Sin(dLa/2) + math.Cos(la1)*math.Cos(la2)*math.Sin(dLo/2)*math.Sin(dLo/2)
	return 2 * r * math.Asin(math.Min(1, math.Sqrt(h)))
}

func rad(d float64) float64 { return d * math.Pi / 180 }
