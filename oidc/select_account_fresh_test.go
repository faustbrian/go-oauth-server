package oidc

import (
	"context"
	"testing"
	"time"

	oauth "github.com/faustbrian/go-oauth-server"
)

func TestSelectedZeroAgeRequiresGenuineNewSameAccountAuthentication(t *testing.T) {
	now := time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)
	issuer, _ := oauth.NewIssuer("https://issuer.example")
	s := isolatedClaimsService(Config{Issuer: issuer, Clock: clockFunc(func() time.Time { return now }), MaximumDuration: time.Second})
	in := oauth.OIDCAuthorizationInput{Issuer: issuer, Request: oauth.AuthorizationRequest{Prompt: "select_account", MaxAge: new(uint32(0)), Scopes: []string{"openid"}}, Session: silentSession(t, now)}
	for _, sameSessionContext := range []bool{false, true} {
		if sameSessionContext {
			in.Reauthentication = &oauth.OIDCReauthenticationInput{OriginalSession: in.Session.Session, RequestedAt: now.Add(-time.Second)}
		}
		out, err := s.ValidateAuthorization(context.Background(), in)
		if err != nil || !out.Accepted || out.Authentication != oauth.OIDCAuthenticationFresh || !out.AuthenticationUntil.IsZero() {
			t.Fatal("selected account or unchanged session manufactured immediate freshness", err)
		}
	}
}
