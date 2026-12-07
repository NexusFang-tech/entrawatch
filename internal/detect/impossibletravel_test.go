package detect

import (
	"testing"
	"time"

	"github.com/NexusFang-tech/entrawatch/internal/config"
	"github.com/NexusFang-tech/entrawatch/internal/model"
)

func TestImpossibleTravel_FiresOnFastPair(t *testing.T) {
	reset()
	// Raleigh → London (~6200 km) in 1 hour = far over the 900 km/h ceiling.
	s := []model.SignIn{
		geoOK("a@x", "1.1.1.1", "Browser", 35.78, -78.64, t0),
		geoOK("a@x", "2.2.2.2", "Browser", 51.51, -0.13, t0.Add(time.Hour)),
	}
	f := ImpossibleTravel{}.Run(s)
	if len(f) != 1 {
		t.Fatalf("want 1 finding, got %d", len(f))
	}
	if f[0].ATTACK != "T1078" || f[0].Severity != High {
		t.Fatalf("unexpected finding: %+v", f[0])
	}
}

func TestImpossibleTravel_SuppressedByTrustedOrigin(t *testing.T) {
	// A trusted app on one leg means that leg is a service, not a location.
	SetConfig(&config.Config{TrustedApps: []string{"Contoso Web Portal"}})
	defer reset()
	s := []model.SignIn{
		geoOK("a@x", "1.1.1.1", "Browser", 35.78, -78.64, t0),
		geoOK("a@x", "203.0.113.50", "Contoso Web Portal", 51.51, -0.13, t0.Add(time.Hour)),
	}
	if f := (ImpossibleTravel{}).Run(s); len(f) != 0 {
		t.Fatalf("trusted origin should suppress the pair, got %d", len(f))
	}
}

func TestImpossibleTravel_IgnoresSameIP(t *testing.T) {
	reset()
	// One IP resolved to two different cities (geo-IP jitter), seconds apart.
	a := geoOK("a@x", "65.50.132.117", "Browser", 36.16, -86.78, t0)          // Nashville
	b := geoOK("a@x", "65.50.132.117", "Browser", 33.95, -83.99, t0.Add(30*time.Second)) // Lawrenceville
	if f := (ImpossibleTravel{}).Run([]model.SignIn{a, b}); len(f) != 0 {
		t.Fatalf("same IP must not be treated as travel, got %d", len(f))
	}
}

func TestImpossibleTravel_SlowTravelIsFine(t *testing.T) {
	reset()
	// Same hop, but a full day apart — well within feasible travel.
	s := []model.SignIn{
		geoOK("a@x", "1.1.1.1", "Browser", 35.78, -78.64, t0),
		geoOK("a@x", "2.2.2.2", "Browser", 51.51, -0.13, t0.Add(24*time.Hour)),
	}
	if f := (ImpossibleTravel{}).Run(s); len(f) != 0 {
		t.Fatalf("slow travel should not fire, got %d", len(f))
	}
}
