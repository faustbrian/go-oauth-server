//go:build integration && oauthflow

package oauthpostgres_test

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"testing"
	"time"

	"github.com/faustbrian/go-clock"
	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
	migrationdb "github.com/faustbrian/go-migrations/v3/postgres"
	oauth "github.com/faustbrian/go-oauth-server"
	op "github.com/faustbrian/go-oauth-server/oidc"
	oauthpostgres "github.com/faustbrian/go-oauth-server/postgres"
	"github.com/jackc/pgx/v5/stdlib"
	"golang.org/x/oauth2"
)

func installManagedPublicUserInfoBearer(t *testing.T, f authenticatedPasswordFixture) {
	t.Helper()
	db := stdlib.OpenDB(*f.pool.Raw().Config().ConnConfig)
	defer db.Close()
	backend, err := migrationdb.New(db)
	if err != nil {
		t.Fatal(err)
	}
	backend, err = backend.ForNamespace("oauth_server")
	if err != nil {
		t.Fatal(err)
	}
	var source migrations.Source = oauthpostgres.MigrationSource{Schema: "oauth_store", Version: 7000}
	source = oauthpostgres.ConsentMigrationSource{Base: source, Schema: "oauth_store", Version: 7002}
	source = oauthpostgres.ClientMigrationSource{Base: source, Schema: "oauth_store", Version: 7003}
	source = oauthpostgres.ClientPublicMigrationSource{Base: source, Schema: "oauth_store", Version: 7004}
	source = oauthpostgres.SigningMigrationSource{Base: source, Schema: "oauth_store", Version: 7005}
	source = oauthpostgres.UserInfoBearerMigrationSource{Base: source, Schema: "oauth_store", Version: 7006}
	runner, err := migrations.NewRunner(source, backend)
	if err != nil {
		t.Fatal(err)
	}
	installed, err := runner.Up(f.ctx)
	if err != nil || len(installed.Records()) != 1 {
		t.Fatal("bearer locator did not append to the exact managed public migration history", err)
	}
	replayed, err := runner.Up(f.ctx)
	if err != nil || len(replayed.Records()) != 0 {
		t.Fatal("managed public bearer migration history was not stable", err)
	}
}

func TestNativeManagedPublicBearerUserInfoMatchesIndependentTokenSubject(t *testing.T) {
	f := passwordFixture(t)
	signer, subjectKey := managedOIDCFixture(t, &f, false)
	installManagedPublicUserInfoBearer(t, f)
	f.oauth.Protocol.ManagedClients.PublicOIDC = true
	manager, _, _ := managedOIDCServices(t, f, signer, subjectKey)
	request := clientCreateRequest(t, f, "managed-public-openid-bearer")
	request.Public, request.Scopes = true, []string{"openid"}
	created, err := manager.ClientCreate(f.ctx, request)
	if err != nil || created.Completion.Outcome != identity.CommitOutcomeCommitted || !created.Client.Public || created.Client.AuthenticationMethod != "none" || created.Client.SubjectRegistration != nil || !slices.Equal(created.Client.Scopes, request.Scopes) {
		t.Fatal("genuine manager did not commit the minimal public openid registration", err)
	}
	if _, err := created.Secret.Reveal(); err == nil {
		t.Fatal("public registration disclosed a client secret")
	}
	var noSecret bool
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT secret_digest IS NULL FROM oauth_store.managed_clients WHERE client_id=$1`, created.Client.ID).Scan(&noSecret); err != nil || !noSecret {
		t.Fatal("public registration persisted a client secret", err)
	}
	compose := func() (*oauth.Service, *op.Service) {
		t.Helper()
		store, err := oauthpostgres.NewPublicBearerUserInfoStore(f.pool, f.oauth, f.keys)
		if err != nil {
			t.Fatal("native managed public bearer store composition failed", err)
		}
		core, err := oauth.NewService(f.oauth.Protocol, oauth.Dependencies{Sessions: f.sessions, Store: store, Clients: store})
		if err != nil {
			t.Fatal(err)
		}
		issuer := f.oauth.Protocol.Issuer.String()
		child, err := op.NewService(op.Config{Issuer: f.oauth.Protocol.Issuer, JWKSURI: issuer + "/oauth2/jwks", UserInfoEndpoint: issuer + "/oauth2/userinfo", Signing: signer, SubjectKey: subjectKey, Clock: clock.System{}, MaximumDuration: 4 * time.Second}, core)
		if err != nil {
			t.Fatal(err)
		}
		service, err := core.WithOIDC(child)
		if err != nil {
			t.Fatal(err)
		}
		return service, child
	}
	service, child := compose()
	consumer := newManagedClaimsRP(t, f, service, child, created.Client)
	consumer.client.Scopes = []string{"openid"}
	verifier := oauth2.GenerateVerifier()
	const nonce = "public-bearer-original-nonce"
	authorization, err := http.NewRequestWithContext(consumer.ctx, http.MethodGet, consumer.client.AuthCodeURL("public-bearer-state", oauth2.S256ChallengeOption(verifier), oauth2.SetAuthURLParam("nonce", nonce), oauth2.SetAuthURLParam("resource", created.Client.Resource)), nil)
	if err != nil {
		t.Fatal(err)
	}
	response, err := consumer.http.Do(authorization)
	if err != nil {
		t.Fatal("real password session and explicit consent did not issue a public S256 code", err)
	}
	response.Body.Close()
	callback, err := url.Parse(response.Header.Get("Location"))
	if err != nil || callback.Query().Get("state") != "public-bearer-state" || callback.Query().Get("iss") != f.oauth.Protocol.Issuer.String() || callback.Query().Get("code") == "" {
		t.Fatal("public bearer authorization callback lost issuer, state or code", err)
	}
	token, err := consumer.client.Exchange(consumer.ctx, callback.Query().Get("code"), oauth2.VerifierOption(verifier))
	if err != nil || token.AccessToken == "" || token.RefreshToken == "" || !time.Now().Before(token.Expiry) {
		t.Fatal("secretless public S256 exchange did not issue current access and refresh tokens", err)
	}
	wire, ok := token.Extra("id_token").(string)
	if !ok {
		t.Fatal("public bearer code exchange omitted the signed ID token")
	}
	verified, err := consumeIDToken(consumer.ctx, consumer.provider, wire, nonce, created.Client.ID)
	if err != nil || verified.Subject == "" || !time.Now().Before(verified.Expiry) {
		t.Fatal("independent RP rejected public bearer signature, issuer, audience, nonce or expiry", err)
	}
	assertSubject := func(current *oauth.Service, oidc *op.Service, access string) time.Time {
		t.Helper()
		source, err := current.UserInfoSourceByBearer(f.ctx, oauth.UserInfoBearerRequest{AccessToken: access})
		if err != nil || source.ClientID != created.Client.ID || source.ExpectedSubject != verified.Subject || !slices.Equal(source.Scopes, []string{"openid"}) || !time.Now().Before(source.ExpiresAt) {
			t.Fatal("public access bearer did not locate its exact live registration and independent subject", err)
		}
		info, err := oidc.UserInfoByBearer(f.ctx, oauth.UserInfoBearerRequest{AccessToken: access})
		if err != nil || info != (op.UserInfo{Subject: verified.Subject}) {
			t.Fatal("bearer-only OIDC child did not preserve the independently verified public subject", err)
		}
		serialized, err := json.Marshal(info)
		if err != nil {
			t.Fatal(err)
		}
		var claims map[string]json.RawMessage
		if err := json.Unmarshal(serialized, &claims); err != nil || len(claims) != 1 || claims["sub"] == nil {
			t.Fatal("openid-only public bearer UserInfo disclosed claims beyond sub", err)
		}
		return source.ExpiresAt
	}
	assertSubject(service, child, token.AccessToken)
	fresh, freshChild := compose()
	assertSubject(fresh, freshChild, token.AccessToken)
	rotated, err := fresh.Token(f.ctx, oauth.TokenRequest{GrantType: oauth.RefreshTokenGrant, ClientID: created.Client.ID, RefreshToken: token.RefreshToken, Network: "192.0.2.1"})
	if err != nil || rotated.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("fresh public bearer composition could not refresh without a secret", err)
	}
	access, err := rotated.AccessToken.Reveal()
	if err != nil {
		t.Fatal(err)
	}
	expiresAt := assertSubject(fresh, freshChild, access)
	list := ownConsentCommand(t, f, oauth.ConsentEnumerate, "", 0).Input()
	list.Limit = 10
	command, err := oauth.NewConsentCommand(list)
	if err != nil {
		t.Fatal(err)
	}
	consents, err := fresh.ConsentList(f.ctx, oauth.ConsentListRequest{Consent: command})
	if err != nil || len(consents.Page.Items()) != 1 || consents.NextCursor.String() != "" {
		t.Fatal("own-consent list did not retain the exact managed public approval", err)
	}
	consent := consents.Page.Items()[0]
	if consent.ClientID() != created.Client.ID || !slices.Equal(consent.Scopes(), []string{"openid"}) {
		t.Fatal("own-consent list changed the registered public openid approval")
	}
	withdrawn, err := fresh.ConsentDelete(f.ctx, oauth.ConsentDeleteRequest{Consent: ownConsentCommand(t, f, oauth.ConsentRemove, consent.ID(), consent.Version())})
	if err != nil || !withdrawn.Deleted {
		t.Fatal("ordinary public client consent withdrawal failed", err)
	}
	if info, err := freshChild.UserInfoByBearer(f.ctx, oauth.UserInfoBearerRequest{AccessToken: access}); !errors.Is(err, oauth.ErrAccessDenied) || info != (op.UserInfo{}) {
		t.Fatal("withdrawn public consent left bearer-only UserInfo available", err)
	}
	if !time.Now().Before(expiresAt) {
		t.Fatal("public access expired before consent-withdrawal denial could be established")
	}
}
