package oidc

import (
	"testing"
	"time"

	oauth "github.com/faustbrian/go-oauth-server"
)

func TestSelectedPositiveAgeDefersActorDeadlineUntilActualChoice(t *testing.T) {
	now := time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)
	issuer, _ := oauth.NewIssuer("https://issuer.example")
	s := isolatedClaimsService(Config{Issuer: issuer, Clock: clockFunc(func() time.Time { return now }), MaximumDuration: time.Second})
	in := oauth.OIDCAuthorizationInput{Issuer: issuer, Request: oauth.AuthorizationRequest{Prompt: "select_account", MaxAge: new(uint32(120)), Scopes: []string{"openid"}}, Session: silentSession(t, now)}
	pending, err := s.ValidateAuthorization(t.Context(), in)
	if err != nil || !pending.Accepted || pending.Authentication != oauth.OIDCAuthenticationFresh || !pending.AuthenticationUntil.IsZero() {
		t.Fatal("original actor's age was used as selected-account authentication", err)
	}
	in.Reauthentication = &oauth.OIDCReauthenticationInput{OriginalSession: in.Session.Session, RequestedAt: now.Add(-time.Second)}
	selected, err := s.ValidateAuthorization(t.Context(), in)
	if err != nil || !selected.Accepted || selected.Authentication != oauth.OIDCAuthenticationCurrent || !selected.AuthenticationUntil.Equal(now.Add(time.Minute)) {
		t.Fatal("selected current account was forced to reauthenticate or renewed its deadline", err)
	}
	in.Request.MaxAge = new(uint32(30))
	expired, err := s.ValidateAuthorization(t.Context(), in)
	if err != nil || !expired.Accepted || expired.Authentication != oauth.OIDCAuthenticationFresh || !expired.AuthenticationUntil.IsZero() {
		t.Fatal("expired selected proof bypassed genuine fresh authentication", err)
	}
}
