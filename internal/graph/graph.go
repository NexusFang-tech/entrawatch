// Package graph pulls Microsoft Entra sign-in logs directly from Microsoft
// Graph using the client-credentials (app-only) flow, so ENTRA::WATCH can run
// against a live tenant instead of a manual JSON export.
//
// Requires an app registration with the AuditLog.Read.All APPLICATION
// permission (admin-consented). The sign-in logs API also requires the tenant
// to have Entra ID P1 or P2.
package graph

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/NexusFang-tech/entrawatch/internal/model"
)

const (
	tokenHost = "https://login.microsoftonline.com"
	graphBase = "https://graph.microsoft.com/v1.0"
)

// Creds are the app-registration credentials for the client-credentials flow.
type Creds struct {
	TenantID     string
	ClientID     string
	ClientSecret string
}

// LoadCreds reads credentials from environment variables, so secrets never land
// in the repo or shell history:
//
//	ENTRAWATCH_TENANT_ID, ENTRAWATCH_CLIENT_ID, ENTRAWATCH_CLIENT_SECRET
func LoadCreds() (Creds, error) {
	c := Creds{
		TenantID:     os.Getenv("ENTRAWATCH_TENANT_ID"),
		ClientID:     os.Getenv("ENTRAWATCH_CLIENT_ID"),
		ClientSecret: os.Getenv("ENTRAWATCH_CLIENT_SECRET"),
	}
	var missing []string
	if c.TenantID == "" {
		missing = append(missing, "ENTRAWATCH_TENANT_ID")
	}
	if c.ClientID == "" {
		missing = append(missing, "ENTRAWATCH_CLIENT_ID")
	}
	if c.ClientSecret == "" {
		missing = append(missing, "ENTRAWATCH_CLIENT_SECRET")
	}
	if len(missing) > 0 {
		return c, fmt.Errorf("missing env var(s): %s", strings.Join(missing, ", "))
	}
	return c, nil
}

var httpClient = &http.Client{Timeout: 60 * time.Second}

// token performs the client-credentials grant and returns a bearer token.
func token(ctx context.Context, c Creds) (string, error) {
	form := url.Values{
		"grant_type":    {"client_credentials"},
		"client_id":     {c.ClientID},
		"client_secret": {c.ClientSecret},
		"scope":         {"https://graph.microsoft.com/.default"},
	}
	endpoint := fmt.Sprintf("%s/%s/oauth2/v2.0/token", tokenHost, url.PathEscape(c.TenantID))
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	resp, err := httpClient.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("token request failed (%d): %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	var tr struct {
		AccessToken string `json:"access_token"`
		Error       string `json:"error"`
		ErrorDesc   string `json:"error_description"`
	}
	if err := json.Unmarshal(body, &tr); err != nil {
		return "", err
	}
	if tr.AccessToken == "" {
		return "", fmt.Errorf("no access token returned: %s — %s", tr.Error, tr.ErrorDesc)
	}
	return tr.AccessToken, nil
}

// SignInURL builds the first-page sign-ins query, optionally filtered to events
// at or after `since`. Exposed so the filter formatting can be unit-tested.
func SignInURL(since time.Time) string {
	u := graphBase + "/auditLogs/signIns?$top=1000"
	if !since.IsZero() {
		u += "&$filter=" + url.QueryEscape("createdDateTime ge "+since.UTC().Format(time.RFC3339))
	}
	return u
}

// FetchSignIns pulls sign-in events at or after `since`, following
// @odata.nextLink paging until the result set is exhausted.
func FetchSignIns(ctx context.Context, c Creds, since time.Time) ([]model.SignIn, error) {
	tok, err := token(ctx, c)
	if err != nil {
		return nil, err
	}

	var all []model.SignIn
	next := SignInURL(since)
	for next != "" {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, next, nil)
		if err != nil {
			return nil, err
		}
		req.Header.Set("Authorization", "Bearer "+tok)

		resp, err := httpClient.Do(req)
		if err != nil {
			return nil, err
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return nil, fmt.Errorf("graph request failed (%d): %s", resp.StatusCode, strings.TrimSpace(string(body)))
		}

		var page struct {
			Value json.RawMessage `json:"value"`
			Next  string          `json:"@odata.nextLink"`
		}
		if err := json.Unmarshal(body, &page); err != nil {
			return nil, err
		}
		if len(page.Value) > 0 {
			var items []model.SignIn
			if err := json.Unmarshal(page.Value, &items); err != nil {
				return nil, err
			}
			all = append(all, items...)
		}
		next = page.Next
	}
	return all, nil
}
