package graph

import (
	"strings"
	"testing"
	"time"
)

func TestSignInURL_NoFilterWhenZeroTime(t *testing.T) {
	u := SignInURL(time.Time{})
	if strings.Contains(u, "$filter") {
		t.Fatalf("zero time should produce no $filter: %s", u)
	}
	if !strings.Contains(u, "$top=1000") {
		t.Fatalf("expected paging $top: %s", u)
	}
}

func TestSignInURL_FiltersFromSince(t *testing.T) {
	since := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	u := SignInURL(since)
	if !strings.Contains(u, "createdDateTime") {
		t.Fatalf("expected createdDateTime filter: %s", u)
	}
	// RFC3339 with ':' URL-escaped to %3A.
	if !strings.Contains(u, "2026-12-01T00%3A00%3A00Z") {
		t.Fatalf("expected escaped RFC3339 cutoff: %s", u)
	}
}

func TestLoadCreds_ReportsMissing(t *testing.T) {
	t.Setenv("ENTRAWATCH_TENANT_ID", "")
	t.Setenv("ENTRAWATCH_CLIENT_ID", "")
	t.Setenv("ENTRAWATCH_CLIENT_SECRET", "")
	if _, err := LoadCreds(); err == nil {
		t.Fatal("expected an error when all creds are missing")
	}
}
