package oauthpostgres

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"testing"
	"time"

	"github.com/faustbrian/go-clock"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
	oauth "github.com/faustbrian/go-oauth-server"
)

func nativeAuthorizationPreloginRecord(t *testing.T) (*Store, oauth.AuthorizationContextBindings, session.PreAuthTransaction, session.Token, time.Time) {
	t.Helper()
	issued := time.Date(2026, 12, 21, 6, 0, 0, 123000000, time.UTC)
	issuer, _ := oauth.NewIssuer("https://issuer.example")
	request := oauth.AuthorizationRequest{ClientID: "managed.abcdefghijklmnopqrstuw", RedirectURI: "https://client.example/cb", CodeChallenge: base64.RawURLEncoding.EncodeToString(make([]byte, 32)), Resource: "https://api.example", Scopes: []string{"identity:read"}, State: "original-state"}
	scope, err := oauth.AuthorizationPreloginScope(issuer, "test", 1, request)
	if err != nil {
		t.Fatal(err)
	}
	key, err := session.NewDigestKey(1, []byte("01234567890123456789012345678901"))
	if err != nil {
		t.Fatal(err)
	}
	cookie, err := session.ParseToken(base64.RawURLEncoding.EncodeToString([]byte("12345678901234567890123456789012")))
	if err != nil {
		t.Fatal(err)
	}
	binding := session.PreAuthBinding{ID: "AQEBAQEBAQEBAQEBAQEBAQ", Intent: session.PreAuthIntent{TenantID: "tenant", Action: session.OAuthAuthorizationPreAuthAction, Origin: issuer.String(), CallbackURL: request.RedirectURI, PolicyID: "policy", PolicyVersion: 1, Purpose: session.PreAuthOAuthAuthorization, Nonce: [32]byte{1}}, IssuedAt: issued, ExpiresAt: issued.Add(5 * time.Minute)}
	digest, err := cookie.OAuthAuthorizationPreAuthDigest(key, binding, scope)
	if err != nil {
		t.Fatal(err)
	}
	flow, err := session.NewOAuthAuthorizationPreAuthTransaction(session.OAuthAuthorizationPreAuthTransactionSpec{Transaction: session.PreAuthTransactionSpec{Binding: binding, Cookie: digest, Version: 1}, Scope: scope})
	if err != nil {
		t.Fatal(err)
	}
	store := &Store{config: Config{PolicyID: "policy", Coordinator: kernel.CoordinatorConfig{AdmissionPolicy: &kernel.CommandQueryPolicy{PolicyVersion: 1}}, Protocol: oauth.Config{AccessFormat: oauth.AccessFormatOpaque, Issuer: issuer, Environment: "test", Clock: clock.System{}, MaximumDuration: time.Second, ManagedClients: &oauth.ManagedClientPolicy{TenantID: "tenant"}}}, prelogin: &authorizationPreloginProfile{key: key, keys: []session.DigestKey{key}, activeVersion: 1}}
	bound := oauth.AuthorizationContextBindings{TenantID: "tenant", FlowID: binding.ID, Scope: scope, Request: request, IssuedAt: binding.IssuedAt.Truncate(time.Second), ExpiresAt: binding.ExpiresAt.Truncate(time.Second)}
	return store, bound, flow, cookie, issued.Add(time.Second)
}

func TestAuthorizationPreloginNativeOriginalScopeCookieAndTimeline(t *testing.T) {
	for _, variant := range []string{"matching", "retained-key", "withdrawn-key", "wrong-cookie", "wrong-tenant", "wrong-flow", "wrong-client-version", "changed-request", "changed-redirect", "renewed-expiry", "expired", "foreign-policy", "unselected"} {
		t.Run(variant, func(t *testing.T) {
			store, bound, flow, cookie, now := nativeAuthorizationPreloginRecord(t)
			switch variant {
			case "retained-key", "withdrawn-key":
				next, _ := session.NewDigestKey(2, []byte("34567890123456789012345678901234"))
				store.prelogin.key, store.prelogin.activeVersion = next, 2
				if variant == "retained-key" {
					store.prelogin.keys = append(store.prelogin.keys, next)
				} else {
					store.prelogin.keys = []session.DigestKey{next}
				}
			case "wrong-cookie":
				cookie, _ = session.ParseToken(base64.RawURLEncoding.EncodeToString([]byte("23456789012345678901234567890123")))
			case "wrong-tenant":
				bound.TenantID = "other"
			case "wrong-flow":
				bound.FlowID, _ = identity.NewPreAuthTransactionID()
			case "wrong-client-version":
				bound.Scope.ClientVersion++
			case "changed-request":
				bound.Request.State += "-other"
			case "changed-redirect":
				bound.Scope.RedirectURI += "?other=1"
			case "renewed-expiry":
				bound.ExpiresAt = bound.ExpiresAt.Add(time.Second)
			case "expired":
				now = bound.ExpiresAt
			case "foreign-policy":
				store.config.PolicyID = "other"
			case "unselected":
				store.prelogin = nil
			}
			input, err := store.authorizationPreloginRecord(bound, flow, cookie, "signing-key", now)
			if variant != "matching" && variant != "retained-key" {
				if err == nil || input != (authorizationPreloginInput{}) {
					t.Fatal("foreign or renewed original preauth authority admitted", err)
				}
				return
			}
			if err != nil || input.FlowID != bound.FlowID || !input.ExpiresAt.Equal(bound.ExpiresAt) || input.CookieKeyVersion != 1 || input.CookieSum == ([32]byte{}) || input.SigningKeyID != "signing-key" {
				t.Fatal("original private phase metadata lost binding", err)
			}
		})
	}
}

func TestAuthorizationPreloginNativeMetadataDoesNotChangeLegacyPhaseFraming(t *testing.T) {
	legacy, err := json.Marshal(phaseInput{})
	if err != nil {
		t.Fatal(err)
	}
	var fields map[string]json.RawMessage
	if json.Unmarshal(legacy, &fields) != nil {
		t.Fatal("invalid legacy phase framing")
	}
	if _, exists := fields["AuthorizationPrelogin"]; exists {
		t.Fatal("nil selected profile changed retained legacy input bytes")
	}
	store, bound, flow, cookie, now := nativeAuthorizationPreloginRecord(t)
	input, err := store.authorizationPreloginRecord(bound, flow, cookie, "signing-key", now)
	if err != nil {
		t.Fatal(err)
	}
	selected, err := json.Marshal(phaseInput{AuthorizationPrelogin: &input})
	if err != nil || string(selected) == string(legacy) {
		t.Fatal("selected original flow omitted from encrypted input commitment", err)
	}
}

func TestAuthorizationPreloginNativeCannotConsumeWithoutOriginalWorkOrCustody(t *testing.T) {
	store, bound, flow, cookie, now := nativeAuthorizationPreloginRecord(t)
	input, err := store.authorizationPreloginRecord(bound, flow, cookie, "signing-key", now)
	if err != nil {
		t.Fatal(err)
	}
	p := &phase{store: store, input: phaseInput{Transition: createInteraction, AuthorizationPrelogin: &input}}
	if err := p.reserveAuthorizationPrelogin(context.Background(), kernel.Work{}); err == nil {
		t.Fatal("selected transition consumed without original sealed Work and custody")
	}
	if err := p.finalizeAuthorizationPrelogin(context.Background(), kernel.Work{}); err == nil {
		t.Fatal("selected transition finalized without original sealed Work and custody")
	}
	if err := p.checkAuthorizationPrelogin(context.Background(), kernel.Work{}); err == nil {
		t.Fatal("stored metadata was treated as live context/cookie custody")
	}
	legacy := &phase{}
	if legacy.reserveAuthorizationPrelogin(context.Background(), kernel.Work{}) != nil || legacy.finalizeAuthorizationPrelogin(context.Background(), kernel.Work{}) != nil || legacy.checkAuthorizationPrelogin(context.Background(), kernel.Work{}) != nil {
		t.Fatal("unselected legacy phase changed behavior")
	}
}
