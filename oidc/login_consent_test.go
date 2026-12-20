package oidc

import (
	"context"
	"testing"
	"time"

	oauth "github.com/faustbrian/go-oauth-server"
)

func TestLoginConsentPromptRequiresFreshAuthenticationWithExistingConsent(t *testing.T) {
	now := time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)
	issuer, _ := oauth.NewIssuer("https://issuer.example")
	s := isolatedClaimsService(Config{Issuer: issuer, Clock: clockFunc(func() time.Time { return now }), MaximumDuration: time.Second})
	for _, prompt := range []string{"login consent", "consent login"} {
		in := oauth.OIDCAuthorizationInput{Issuer: issuer, Request: oauth.AuthorizationRequest{Prompt: prompt, Scopes: []string{"openid"}}, Session: silentSession(t, now)}
		out, err := s.ValidateAuthorization(context.Background(), in)
		if err != nil || !out.Accepted || out.Authentication != oauth.OIDCAuthenticationFresh || !out.AuthenticationUntil.IsZero() {
			t.Errorf("combined prompt did not require genuine fresh authentication: %v", err)
		}
	}
}
