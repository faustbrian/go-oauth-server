//go:build integration && oauthflow

package oauthpostgres_test

import (
	"errors"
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
)

func installPublicPairwiseUserInfoBearer(t *testing.T, f authenticatedPasswordFixture) {
	t.Helper()
	var source migrations.Source = oauthpostgres.ConsentMigrationSource{Base: oauthpostgres.MigrationSource{Schema: "oauth_store", Version: 7000}, Schema: "oauth_store", Version: 7002}
	source = oauthpostgres.ClientMigrationSource{Base: source, Schema: "oauth_store", Version: 7003}
	source = oauthpostgres.ClientRotationMigrationSource{Base: source, Schema: "oauth_store", Version: 7004}
	source = oauthpostgres.ClientPublicMigrationSource{Base: source, Schema: "oauth_store", Version: 7005}
	source = oauthpostgres.SigningMigrationSource{Base: source, Schema: "oauth_store", Version: 7006}
	source = oauthpostgres.PairwiseMigrationSource{Base: source, Schema: "oauth_store", Version: 7007}
	source = oauthpostgres.UserInfoBearerMigrationSource{Base: source, Schema: "oauth_store", Version: 7008}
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
	runner, err := migrations.NewRunner(source, backend)
	if err != nil {
		t.Fatal(err)
	}
	if result, err := runner.Up(f.ctx); err != nil || len(result.Records()) != 1 {
		t.Fatal("public pairwise bearer locator did not append to installed history", err)
	}
	if result, err := runner.Up(f.ctx); err != nil || len(result.Records()) != 0 {
		t.Fatal("public pairwise bearer locator history changed on replay", err)
	}
}

func TestNativePublicPairwiseBearerUserInfoMatchesIndependentTokenSubject(t *testing.T) {
	f := passwordFixture(t)
	signer, defaultKey := managedPublicPairwiseFixture(t, &f, true)
	registration, _ := oauth.NewOIDCSubjectRegistration("pairwise", "managed.example", "subjects", 1)
	f.oauth.Protocol.ManagedClients.PublicPairwiseRegistrations = []oauth.OIDCSubjectRegistration{registration}
	subjectPolicy := randomPairwisePolicy(t, f, 1)
	legacy, legacyChild, legacyStore := managedPairwiseServices(t, f, signer, defaultKey, subjectPolicy)
	key, err := subjectPolicy.KeyRegistration(1)
	if err != nil || legacyStore.InstallSubjectKey(f.ctx, key) != nil || legacyStore.ActivateSubjectKey(f.ctx, "subjects", 1, 1) != nil {
		t.Fatal("original public pairwise subject custody unavailable", err)
	}
	request := clientCreateRequest(t, f, "public-pairwise-bearer-create")
	request.Public, request.Scopes, request.SubjectRegistration = true, []string{"openid"}, &registration
	created, err := legacy.ClientCreate(f.ctx, request)
	if err != nil || !created.Client.Public || created.Client.AuthenticationMethod != "none" || created.Secret != (oauth.Token{}) {
		t.Fatal("genuine public pairwise creation changed no-secret authority", err)
	}
	oldToken, originalSubject := consumeManagedPublicPairwise(t, f, legacy, legacyChild, created.Client, "public-pairwise-before-bearer")
	installPublicPairwiseUserInfoBearer(t, f)
	var rows int
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT count(*) FROM oauth_store.userinfo_bearer_locators`).Scan(&rows); err != nil || rows != 0 {
		t.Fatal("public pairwise activation backfilled old token locators", err)
	}
	missingRegistration := f.oauth
	missingPolicy := *missingRegistration.Protocol.ManagedClients
	missingPolicy.PublicPairwiseRegistrations = nil
	missingRegistration.Protocol.ManagedClients = &missingPolicy
	if store, err := oauthpostgres.NewPublicPairwiseBearerUserInfoStore(f.pool, missingRegistration, f.keys); !errors.Is(err, oauth.ErrInvalidRequest) || store != nil {
		t.Fatal("public pairwise bearer constructor omitted its explicit registration ceiling", err)
	}
	compose := func() (*oauth.Service, *op.Service, *oauthpostgres.Store) {
		t.Helper()
		store, err := oauthpostgres.NewPublicPairwiseBearerUserInfoStore(f.pool, f.oauth, f.keys)
		if err != nil {
			t.Fatal("selected public pairwise bearer owner could not compose", err)
		}
		core, err := oauth.NewService(f.oauth.Protocol, oauth.Dependencies{Sessions: f.sessions, Store: store, Clients: store})
		if err != nil {
			t.Fatal(err)
		}
		issuer := f.oauth.Protocol.Issuer.String()
		child, err := op.NewService(op.Config{Issuer: f.oauth.Protocol.Issuer, JWKSURI: issuer + "/oauth2/jwks", UserInfoEndpoint: issuer + "/oauth2/userinfo", Signing: signer, SubjectKey: defaultKey, SubjectPolicy: subjectPolicy, Clock: clock.System{}, MaximumDuration: 4 * time.Second}, core)
		if err != nil {
			t.Fatal(err)
		}
		service, err := core.WithOIDC(child)
		if err != nil {
			t.Fatal(err)
		}
		return service, child, store
	}
	service, child, _ := compose()
	currentToken, verified := consumeManagedPublicPairwise(t, f, service, child, created.Client, "public-pairwise-with-bearer")
	if verified.Subject != originalSubject.Subject {
		t.Fatal("bearer activation changed the original independently verified pairwise subject")
	}
	assertSubject := func(current *oauth.Service, provider *op.Service, access string) {
		t.Helper()
		source, err := current.UserInfoSourceByBearer(f.ctx, oauth.UserInfoBearerRequest{AccessToken: access})
		if err != nil || source.ClientID != created.Client.ID || source.ExpectedSubject != verified.Subject || !time.Now().Before(source.ExpiresAt) {
			t.Fatal("public pairwise bearer lost its original current client or subject", err)
		}
		if info, err := provider.UserInfoByBearer(f.ctx, oauth.UserInfoBearerRequest{AccessToken: access}); err != nil || info != (op.UserInfo{Subject: verified.Subject}) {
			t.Fatal("public pairwise bearer UserInfo differs from independently verified sub or discloses extra claims", err)
		}
	}
	assertSubject(service, child, currentToken.AccessToken)
	fresh, freshChild, _ := compose()
	assertSubject(fresh, freshChild, currentToken.AccessToken)
	rotated, err := fresh.Token(f.ctx, oauth.TokenRequest{GrantType: oauth.RefreshTokenGrant, ClientID: created.Client.ID, RefreshToken: currentToken.RefreshToken, Network: "192.0.2.1"})
	if err != nil || rotated.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("public pairwise bearer refresh required a secret or lost its native grant", err)
	}
	access, err := rotated.AccessToken.Reveal()
	if err != nil {
		t.Fatal(err)
	}
	assertSubject(fresh, freshChild, access)
	idToken, ok := currentToken.Extra("id_token").(string)
	if !ok {
		t.Fatal("independent pairwise token response omitted ID-token custody")
	}
	unknown, _ := oauth.NewToken()
	unknownWire, _ := unknown.Reveal()
	for _, denied := range []string{oldToken.AccessToken, currentToken.RefreshToken, idToken, unknownWire} {
		if info, err := freshChild.UserInfoByBearer(f.ctx, oauth.UserInfoBearerRequest{AccessToken: denied}); !errors.Is(err, oauth.ErrAccessDenied) || info != (op.UserInfo{}) {
			t.Fatal("legacy, non-access or unknown custody acquired public pairwise UserInfo", err)
		}
	}
	ordinary, err := oauthpostgres.NewPublicBearerUserInfoStore(f.pool, f.oauth, f.keys)
	if err != nil {
		t.Fatal(err)
	}
	if out, err := ordinary.UserInfoByBearer(f.ctx, oauth.UserInfoBearerRequest{AccessToken: access}); !errors.Is(err, oauth.ErrAccessDenied) || out.ClientID != "" {
		t.Fatal("ordinary public constructor acquired pairwise bearer authority", err)
	}
	for _, variant := range []string{"environment", "issuer", "audience", "registration"} {
		t.Run(variant, func(t *testing.T) {
			foreign := f.oauth
			policy := *foreign.Protocol.ManagedClients
			foreign.Protocol.ManagedClients = &policy
			switch variant {
			case "environment":
				foreign.Protocol.Environment = "other"
			case "issuer":
				foreign.Protocol.Issuer, _ = oauth.NewIssuer("https://other-issuer.example")
				foreign.Protocol.Discovery.AuthorizationEndpoint = foreign.Protocol.Issuer.String() + "/oauth2/authorize"
				foreign.Protocol.Discovery.TokenEndpoint = foreign.Protocol.Issuer.String() + "/oauth2/token"
				foreign.Protocol.Discovery.RevocationEndpoint = foreign.Protocol.Issuer.String() + "/oauth2/revoke"
			case "audience":
				foreign.Protocol.Resource = "https://other-resource.example"
				foreign.Protocol.Clients = append([]oauth.Client(nil), foreign.Protocol.Clients...)
				for i := range foreign.Protocol.Clients {
					foreign.Protocol.Clients[i].Resource = foreign.Protocol.Resource
				}
			case "registration":
				registered, _ := oauth.NewOIDCSubjectRegistration("pairwise", "managed.example", "foreign-subjects", 1)
				policy.PublicPairwiseRegistrations = []oauth.OIDCSubjectRegistration{registered}
			}
			store, err := oauthpostgres.NewPublicPairwiseBearerUserInfoStore(f.pool, foreign, f.keys)
			if err != nil {
				t.Fatal("foreign observer configuration could not exercise actual native denial", err)
			}
			want := oauth.ErrAccessDenied
			if variant == "audience" || variant == "registration" {
				// Stored managed metadata no longer matches this deployment's
				// policy: readManagedClient reports operational unavailability.
				want = oauth.ErrUnavailable
			}
			if out, err := store.UserInfoByBearer(f.ctx, oauth.UserInfoBearerRequest{AccessToken: access}); !errors.Is(err, want) || out.ClientID != "" || out.UserID != "" || out.ExpectedSubject != "" || len(out.Scopes) != 0 {
				t.Fatal("foreign policy did not return its exact native error with empty public pairwise metadata", err)
			}
		})
	}
	f.signOut()
	// Ordinary browser signout retains an independently approved OAuth grant;
	// docs/selected-profile.md distinguishes its actual refresh-family owner.
	assertSubject(fresh, freshChild, access)
	refresh, err := rotated.RefreshToken.Reveal()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fresh.Revoke(f.ctx, oauth.RevokeRequest{ClientID: created.Client.ID, Token: refresh, Hint: oauth.TokenRefresh, Network: "192.0.2.1"}); err != nil {
		t.Fatal("public pairwise grant owner could not revoke its current refresh family", err)
	}
	for _, denied := range []string{currentToken.AccessToken, access} {
		if info, err := freshChild.UserInfoByBearer(f.ctx, oauth.UserInfoBearerRequest{AccessToken: denied}); !errors.Is(err, oauth.ErrAccessDenied) || info != (op.UserInfo{}) {
			t.Fatal("revoked original refresh family left public pairwise bearer authority live", err)
		}
	}
	if !time.Now().Before(currentToken.Expiry) {
		t.Fatal("public pairwise bearer expired before current-authority denial was exercised")
	}
}
