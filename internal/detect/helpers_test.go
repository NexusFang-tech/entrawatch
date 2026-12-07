package detect

import (
	"time"

	"github.com/NexusFang-tech/entrawatch/internal/config"
	"github.com/NexusFang-tech/entrawatch/internal/model"
)

// t0 is a fixed base time so tests are deterministic.
var t0 = time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)

// ok builds a successful sign-in.
func ok(user, ip, app string, at time.Time) model.SignIn {
	return model.SignIn{
		UserPrincipalName: user, IPAddress: ip, AppDisplayName: app,
		CreatedDateTime: at, Status: model.Status{ErrorCode: 0},
	}
}

// fail builds a failed sign-in with the given Entra errorCode.
func fail(user, ip, app string, code int, at time.Time) model.SignIn {
	return model.SignIn{
		UserPrincipalName: user, IPAddress: ip, AppDisplayName: app,
		CreatedDateTime: at, Status: model.Status{ErrorCode: code},
	}
}

// geoOK is a successful sign-in with a geolocation fix (for impossible-travel).
func geoOK(user, ip, app string, lat, lng float64, at time.Time) model.SignIn {
	s := ok(user, ip, app, at)
	s.Location = model.Location{
		City: "loc", CountryOrRegion: "US",
		GeoCoordinates: model.GeoCoordinates{Latitude: lat, Longitude: lng},
	}
	return s
}

// reset restores the zero-tuning default config between tests.
func reset() { SetConfig(config.Default()) }
