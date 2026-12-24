//go:build integration && oauthflow

package oauthpostgres_test

import (
	"testing"
	"time"

	"github.com/faustbrian/go-clock"
	oauth "github.com/faustbrian/go-oauth-server"
	op "github.com/faustbrian/go-oauth-server/oidc"
	oauthpostgres "github.com/faustbrian/go-oauth-server/postgres"
)

// RFC 9068 section 6: a pairwise client's JWT access token carries the same
// pairwise subject as its ID token, never the raw user ID. Two clients in one
// sector share it and a client in another sector does not, which a raw user
// ID could not satisfy.
func TestNativeJWTAccessCarriesThePairwiseSubject(t *testing.T) {
	f := passwordFixture(t)
	signer, defaultKey := managedConfidentialOIDCFixture(t, &f, false)
	installPairwiseAfterUserInfoBearer(t, f)
	f.oauth.Protocol.ManagedClients.ConfidentialOIDC = true
	f.oauth.Protocol.ManagedClients.Redirects = append(f.oauth.Protocol.ManagedClients.Redirects, "https://other.example/callback")
	registration, err := oauth.NewOIDCSubjectRegistration("pairwise", "managed.example", "subjects", 1)
	if err != nil {
		t.Fatal(err)
	}
	other, err := oauth.NewOIDCSubjectRegistration("pairwise", "other.example", "subjects", 1)
	if err != nil {
		t.Fatal(err)
	}
	f.oauth.Protocol.ManagedClients.PairwiseRegistrations = []oauth.OIDCSubjectRegistration{registration, other}
	issuer := f.oauth.Protocol.Issuer.String()
	f.oauth.Protocol.AccessFormat = oauth.AccessFormatJWT
	f.oauth.Protocol.Discovery.JWKSURI = issuer + "/oauth2/jwks"
	f.oauth.AccessSigning = f.signingAuthority
	f.oauth.AccessSubjectSource = oauthpostgres.AccessSubjectProjected
	policy := randomPairwisePolicy(t, f, 1)
	store, err := oauthpostgres.NewPairwiseBearerUserInfoStore(f.pool, f.oauth, f.keys)
	if err != nil {
		t.Fatal("pairwise JWT access store selection failed", err)
	}
	core, err := oauth.NewService(f.oauth.Protocol, oauth.Dependencies{Sessions: f.sessions, Store: store, Clients: store})
	if err != nil {
		t.Fatal(err)
	}
	child, err := op.NewService(op.Config{Issuer: f.oauth.Protocol.Issuer, JWKSURI: issuer + "/oauth2/jwks", UserInfoEndpoint: issuer + "/oauth2/userinfo", Signing: signer, SubjectKey: defaultKey, SubjectPolicy: policy, Clock: clock.System{}, MaximumDuration: 4 * time.Second}, core)
	if err != nil {
		t.Fatal(err)
	}
	service, err := core.WithOIDC(child)
	if err != nil {
		t.Fatal(err)
	}
	key, err := policy.KeyRegistration(1)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.InstallSubjectKey(f.ctx, key); err != nil {
		t.Fatal(err)
	}
	if err := store.ActivateSubjectKey(f.ctx, "subjects", 1, 1); err != nil {
		t.Fatal(err)
	}

	subjects := make([]string, 3)
	for i, label := range []string{"jwt-pairwise-first", "jwt-pairwise-same-sector", "jwt-pairwise-other-sector"} {
		request := clientCreateRequest(t, f, label)
		request.Scopes, request.SubjectRegistration = []string{"openid"}, &registration
		if i == 2 {
			request.Redirects, request.SubjectRegistration = []string{"https://other.example/callback"}, &other
		}
		created, err := service.ClientCreate(f.ctx, request)
		if err != nil {
			t.Fatal("managed pairwise registration failed", err)
		}
		secret, err := created.Secret.Reveal()
		if err != nil {
			t.Fatal(err)
		}
		token, verified := consumeManagedPairwise(t, f, service, child, created.Client, secret, label+"-nonce")
		_, claims := decodeAccessJWT(t, token.AccessToken)
		var user string
		if err := f.pool.Raw().QueryRow(f.ctx, "SELECT DISTINCT user_id FROM oauth_store.grants").Scan(&user); err != nil {
			t.Fatal(err)
		}
		if claims["sub"] != verified.Subject || claims["sub"] == user || claims["client_id"] != created.Client.ID {
			t.Fatal("JWT access subject is not the client's pairwise subject", claims["sub"], verified.Subject)
		}
		if info, err := child.UserInfoByBearer(f.ctx, oauth.UserInfoBearerRequest{AccessToken: token.AccessToken}); err != nil || info.Subject != verified.Subject {
			t.Fatal("bearer UserInfo rejected the pairwise JWT access token", err)
		}
		jti, _ := claims["jti"].(string)
		if info, err := child.UserInfoByBearer(f.ctx, oauth.UserInfoBearerRequest{AccessToken: jti}); err == nil || info.Subject != "" {
			t.Fatal("bearer UserInfo accepted the bare jti as an opaque bearer", err)
		}
		// Refresh rotation keeps the pairwise subject in the new access JWT.
		if token.RefreshToken == "" {
			t.Fatal("managed pairwise grant issued no refresh token")
		}
		rotated, err := service.Token(f.ctx, oauth.TokenRequest{GrantType: oauth.RefreshTokenGrant, ClientID: created.Client.ID, ClientAuthentication: confidentialBasic(t, created.Client.ID, secret), RefreshToken: token.RefreshToken, Network: "192.0.2.1"})
		if err != nil {
			t.Fatal("pairwise refresh rotation in the JWT profile", err)
		}
		next, err := rotated.AccessToken.Reveal()
		if err != nil {
			t.Fatal(err)
		}
		if _, nextClaims := decodeAccessJWT(t, next); nextClaims["sub"] != verified.Subject || nextClaims["jti"] == claims["jti"] {
			t.Fatal("rotated pairwise JWT access lost the pairwise subject or reused the jti", nextClaims["sub"])
		}
		subjects[i] = verified.Subject
	}
	if subjects[0] != subjects[1] || subjects[0] == subjects[2] {
		t.Fatal("JWT access subjects lost same-sector stability or distinct-sector isolation", subjects)
	}
}

// With a composed OIDC child, a non-pairwise client's JWT access sub is the
// ID token's keyed public subject, never the raw user ID, on refresh too.
func TestNativeJWTAccessCarriesTheOIDCPublicSubject(t *testing.T) {
	f := passwordFixture(t)
	signer, defaultKey := managedConfidentialOIDCFixture(t, &f, false)
	installUserInfoBearer(t, f)
	f.oauth.Protocol.ManagedClients.ConfidentialOIDC = true
	issuer := f.oauth.Protocol.Issuer.String()
	f.oauth.Protocol.AccessFormat = oauth.AccessFormatJWT
	f.oauth.Protocol.Discovery.JWKSURI = issuer + "/oauth2/jwks"
	f.oauth.Protocol.OwningClientIntrospection = true
	f.oauth.Protocol.Discovery.IntrospectionEndpoint = issuer + "/oauth2/introspect"
	f.oauth.AccessSigning = f.signingAuthority
	f.oauth.AccessSubjectSource = oauthpostgres.AccessSubjectProjected
	store, err := oauthpostgres.NewBearerUserInfoStore(f.pool, f.oauth, f.keys)
	if err != nil {
		t.Fatal("JWT access OIDC store selection failed", err)
	}
	core, err := oauth.NewService(f.oauth.Protocol, oauth.Dependencies{Sessions: f.sessions, Store: store, Clients: store})
	if err != nil {
		t.Fatal(err)
	}
	child, err := op.NewService(op.Config{Issuer: f.oauth.Protocol.Issuer, JWKSURI: issuer + "/oauth2/jwks", UserInfoEndpoint: issuer + "/oauth2/userinfo", Signing: signer, SubjectKey: defaultKey, Clock: clock.System{}, MaximumDuration: 4 * time.Second}, core)
	if err != nil {
		t.Fatal(err)
	}
	service, err := core.WithOIDC(child)
	if err != nil {
		t.Fatal(err)
	}
	request := clientCreateRequest(t, f, "jwt-public-subject")
	request.Scopes = []string{"openid"}
	created, err := service.ClientCreate(f.ctx, request)
	if err != nil {
		t.Fatal("managed confidential OIDC registration failed", err)
	}
	secret, err := created.Secret.Reveal()
	if err != nil {
		t.Fatal(err)
	}
	token, verified := consumeManagedPairwise(t, f, service, child, created.Client, secret, "jwt-public-subject-nonce")
	var user string
	if err := f.pool.Raw().QueryRow(f.ctx, "SELECT DISTINCT user_id FROM oauth_store.grants").Scan(&user); err != nil {
		t.Fatal(err)
	}
	_, claims := decodeAccessJWT(t, token.AccessToken)
	if claims["sub"] != verified.Subject || claims["sub"] == user {
		t.Fatal("JWT access sub is not the ID token's public subject", claims["sub"], verified.Subject)
	}
	rotated, err := service.Token(f.ctx, oauth.TokenRequest{GrantType: oauth.RefreshTokenGrant, ClientID: created.Client.ID, ClientAuthentication: confidentialBasic(t, created.Client.ID, secret), RefreshToken: token.RefreshToken, Network: "192.0.2.1"})
	if err != nil {
		t.Fatal(err)
	}
	next, err := rotated.AccessToken.Reveal()
	if err != nil {
		t.Fatal(err)
	}
	if _, nextClaims := decodeAccessJWT(t, next); nextClaims["sub"] != verified.Subject {
		t.Fatal("refreshed JWT access lost the ID token's public subject", nextClaims["sub"])
	}
	// Introspection under WithOIDC reports the same projected sub for the
	// access token and for the (opaque) refresh token.
	basic := confidentialBasic(t, created.Client.ID, secret)
	refreshed, err := rotated.RefreshToken.Reveal()
	if err != nil {
		t.Fatal(err)
	}
	for name, wire := range map[string]string{"access": next, "refresh": refreshed} {
		if out, err := service.Introspect(f.ctx, oauth.IntrospectRequest{ClientID: created.Client.ID, ClientAuthentication: basic, Token: wire}); err != nil || !out.Active || out.Subject != verified.Subject {
			t.Fatal("introspection under WithOIDC did not report the projected sub", name, out.Subject, err)
		}
	}
}
