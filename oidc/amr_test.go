package oidc

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"strings"
	"testing"
	"time"

	oauth "github.com/faustbrian/go-oauth-server"
)

func amrClaimsService(t *testing.T, now time.Time) (*Service, oauth.Issuer) {
	t.Helper()
	clock := clockFunc(func() time.Time { return now })
	authority, err := oauth.NewSigningAuthority(clock, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if err := authority.AddKey("test", key); err != nil {
		t.Fatal(err)
	}
	if _, err := authority.PublicKeys(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := authority.Activate("test"); err != nil {
		t.Fatal(err)
	}
	signer, err := oauth.NewSigningService(authority, acceptingReservation{})
	if err != nil {
		t.Fatal(err)
	}
	issuer, _ := oauth.NewIssuer("https://issuer.example")
	return isolatedClaimsService(Config{Issuer: issuer, SubjectKey: [32]byte{1}, Signing: signer, Clock: clock, MaximumDuration: time.Second}), issuer
}

func amrPayload(t *testing.T, s *Service, in oauth.OIDCClaimsInput) string {
	t.Helper()
	out, err := s.Claims(context.Background(), in)
	if err != nil {
		t.Fatal("ID token denied", err)
	}
	wire, err := out.IDToken.Reveal()
	if err != nil {
		t.Fatal(err)
	}
	payload, err := base64.RawURLEncoding.DecodeString(strings.Split(wire, ".")[1])
	if err != nil {
		t.Fatal(err)
	}
	return string(payload)
}

// The single-factor payload is pinned byte for byte: admitting password/MFA
// sessions must not change what a password-only session's ID token says.
func TestClaimsKeepsSingleFactorPayloadAndNamesMFAMethods(t *testing.T) {
	now := time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)
	s, issuer := amrClaimsService(t, now)
	in := oauth.OIDCClaimsInput{Issuer: issuer, TenantID: "tenant", UserID: "user", ClientID: "client", Nonce: "n", Scopes: []string{"openid"}, IssuedAt: now, ExpiresAt: now.Add(time.Minute), AuthenticatedAt: now.Add(-time.Minute)}
	single := amrPayload(t, s, in)
	sub := single[strings.Index(single, `"sub":"`)+7:]
	sub = sub[:strings.Index(sub, `"`)]
	want := `{"iss":"https://issuer.example","sub":"` + sub + `","aud":"client","azp":"client","iat":1798372800,"exp":1798372860,"nonce":"n","auth_time":1798372740,"amr":["pwd"]}`
	if single != want {
		t.Fatalf("single-factor ID token changed:\n got %s\nwant %s", single, want)
	}
	for _, c := range []struct {
		amr  []string
		want string
	}{
		{[]string{"mfa", "otp", "pwd"}, `"amr":["mfa","otp","pwd"]}`},
		{[]string{"hwk", "mfa", "pwd"}, `"amr":["hwk","mfa","pwd"]}`},
	} {
		in.AMR = c.amr
		if got := amrPayload(t, s, in); got != strings.TrimSuffix(want, `"amr":["pwd"]}`)+c.want {
			t.Fatal("password/MFA ID token did not name its methods", got)
		}
	}
}

func TestClaimsRefusesUnknownMethods(t *testing.T) {
	now := time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)
	s, issuer := amrClaimsService(t, now)
	for _, amr := range [][]string{{"pwd"}, {"otp", "mfa", "pwd"}, {"mfa", "pwd"}, {"mfa", "otp", "pwd", "hwk"}, {"swk", "mfa", "pwd"}, {"mfa", "pin", "pwd"}} {
		in := oauth.OIDCClaimsInput{Issuer: issuer, TenantID: "tenant", UserID: "user", ClientID: "client", Scopes: []string{"openid"}, IssuedAt: now, ExpiresAt: now.Add(time.Minute), AuthenticatedAt: now.Add(-time.Minute), AMR: amr}
		if out, err := s.Claims(context.Background(), in); !errors.Is(err, oauth.ErrAccessDenied) || out.IDToken != (oauth.IDToken{}) {
			t.Fatal("unsupported amr list was signed", amr)
		}
	}
}
