// Package model defines the subset of the Microsoft Graph signIn resource
// that ENTRA::WATCH detections operate on. Field names/JSON tags match the
// Graph schema so exported Entra sign-in logs deserialize directly.
package model

import (
	"encoding/json"
	"time"
)

type GeoCoordinates struct {
	Latitude  float64 `json:"latitude"`
	Longitude float64 `json:"longitude"`
}

// HasFix reports whether coordinates look like a real geolocation (not 0,0).
func (g GeoCoordinates) HasFix() bool { return g.Latitude != 0 || g.Longitude != 0 }

type Location struct {
	City            string         `json:"city"`
	State           string         `json:"state"`
	CountryOrRegion string         `json:"countryOrRegion"`
	GeoCoordinates  GeoCoordinates `json:"geoCoordinates"`
}

func (l Location) Label() string {
	switch {
	case l.City != "" && l.CountryOrRegion != "":
		return l.City + ", " + l.CountryOrRegion
	case l.CountryOrRegion != "":
		return l.CountryOrRegion
	default:
		return "unknown location"
	}
}

type Status struct {
	ErrorCode         int    `json:"errorCode"`
	FailureReason     string `json:"failureReason"`
	AdditionalDetails string `json:"additionalDetails"`
}

// Succeeded reports whether the sign-in was successful (errorCode 0).
func (s Status) Succeeded() bool { return s.ErrorCode == 0 }

// SignIn is a trimmed Microsoft Graph signIn event.
type SignIn struct {
	ID                        string    `json:"id"`
	CreatedDateTime           time.Time `json:"createdDateTime"`
	UserPrincipalName         string    `json:"userPrincipalName"`
	UserID                    string    `json:"userId"`
	UserDisplayName           string    `json:"userDisplayName"`
	AppDisplayName            string    `json:"appDisplayName"`
	ClientAppUsed             string    `json:"clientAppUsed"`
	IPAddress                 string    `json:"ipAddress"`
	AutonomousSystemNumber    int       `json:"autonomousSystemNumber"`
	Location                  Location  `json:"location"`
	Status                    Status    `json:"status"`
	ConditionalAccessStatus   string    `json:"conditionalAccessStatus"`
	IsInteractive             bool      `json:"isInteractive"`
	AuthenticationRequirement string    `json:"authenticationRequirement"`
	RiskLevelAggregated       string    `json:"riskLevelAggregated"`
	RiskState                 string    `json:"riskState"`
	RiskDetail                string    `json:"riskDetail"`
	RiskEventTypes            []string  `json:"riskEventTypes_v2"`
}

// User returns the best available user identifier for grouping/reporting.
func (s SignIn) User() string {
	if s.UserPrincipalName != "" {
		return s.UserPrincipalName
	}
	return s.UserDisplayName
}

// Parse accepts either a bare JSON array of sign-ins or a Graph response
// envelope of the form {"value": [...]} (both forms occur in the wild:
// the Entra portal download gives an array; the Graph API gives an envelope).
func Parse(raw []byte) ([]SignIn, error) {
	var arr []SignIn
	if err := json.Unmarshal(raw, &arr); err == nil {
		return arr, nil
	}
	var env struct {
		Value []SignIn `json:"value"`
	}
	if err := json.Unmarshal(raw, &env); err != nil {
		return nil, err
	}
	return env.Value, nil
}
