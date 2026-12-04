//go:build integration && oauthflow

package oauthpostgres_test

import (
	"crypto/rand"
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

func installUserInfoBearer(t *testing.T, f authenticatedPasswordFixture) {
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
	base := oauthpostgres.SigningMigrationSource{Base: oauthpostgres.ClientRotationMigrationSource{Base: oauthpostgres.ClientMigrationSource{Base: oauthpostgres.ConsentMigrationSource{Base: oauthpostgres.MigrationSource{Schema: "oauth_store", Version: 7000}, Schema: "oauth_store", Version: 7002}, Schema: "oauth_store", Version: 7003}, Schema: "oauth_store", Version: 7004}, Schema: "oauth_store", Version: 7005}
	source := oauthpostgres.UserInfoBearerMigrationSource{Base: base, Schema: "oauth_store", Version: 7006}
	runner, err := migrations.NewRunner(source, backend)
	if err != nil {
		t.Fatal(err)
	}
	installed, err := runner.Up(f.ctx)
	if err != nil || len(installed.Records()) != 1 {
		t.Fatal("bearer locator forward installation failed", err)
	}
	replay, err := runner.Up(f.ctx)
	if err != nil || len(replay.Records()) != 0 {
		t.Fatal("bearer locator history was not stable", err)
	}
}

func bearerOIDCServices(t *testing.T, f authenticatedPasswordFixture, signer *oauth.SigningService, subjectKey [32]byte) (*oauth.Service, *op.Service, *oauthpostgres.Store) {
	t.Helper()
	store, err := oauthpostgres.NewBearerUserInfoStore(f.pool, f.oauth, f.keys)
	if err != nil {
		t.Fatal(err)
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
	return service, child, store
}

func bearerOIDCClient(t *testing.T, f authenticatedPasswordFixture, service *oauth.Service, label string) (oauth.Client, oauth.ClientAuthentication) {
	t.Helper()
	r := clientCreateRequest(t, f, label)
	r.Scopes = []string{"openid"}
	created, err := service.ClientCreate(f.ctx, r)
	if err != nil {
		t.Fatal("managed confidential OIDC registration failed", err)
	}
	secret, err := created.Secret.Reveal()
	if err != nil {
		t.Fatal(err)
	}
	return created.Client, confidentialBasic(t, created.Client.ID, secret)
}

func issueBearerOIDCTokens(t *testing.T, f authenticatedPasswordFixture, service *oauth.Service, client oauth.Client, basic oauth.ClientAuthentication) (string, string) {
	t.Helper()
	code, verifier := confidentialCodeScopes(t, f, service, client, []string{"openid"})
	started := time.Now()
	issued, err := service.Token(f.ctx, oauth.TokenRequest{GrantType: oauth.AuthorizationCodeGrant, ClientID: client.ID, Code: code, CodeVerifier: verifier, RedirectURI: client.Redirects[0], ClientAuthentication: basic, Network: "192.0.2.1"})
	if err != nil || issued.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("genuine consent/S256/Basic token issuance failed", err)
	}
	t.Logf("native code redemption: %s", time.Since(started))
	access, err := issued.AccessToken.Reveal()
	if err != nil {
		t.Fatal(err)
	}
	refresh, err := issued.RefreshToken.Reveal()
	if err != nil {
		t.Fatal(err)
	}
	return access, refresh
}

func TestNativeBearerUserInfoLocatesTwoOwnersAndKeepsLegacyAuthority(t *testing.T) {
	f := passwordFixtureWithChange(t, true)
	signer, subjectKey := managedConfidentialOIDCFixture(t, &f, false)
	f.oauth.Protocol.ManagedClients.ConfidentialOIDC = true
	legacy, _, _ := managedOIDCServices(t, f, signer, subjectKey)
	first, firstBasic := bearerOIDCClient(t, f, legacy, "bearer-first")
	second, secondBasic := bearerOIDCClient(t, f, legacy, "bearer-second")
	if first.ID == second.ID {
		t.Fatal("fixture did not create distinct registrations")
	}
	oldAccess, oldRefresh := issueBearerOIDCTokens(t, f, legacy, first, firstBasic)
	oldClaims, err := legacy.UserInfoSource(f.ctx, oauth.UserInfoRequest{ClientID: first.ID, AccessToken: oldAccess})
	if err != nil {
		t.Fatal("legacy client-bound authority unavailable", err)
	}
	installUserInfoBearer(t, f)
	var rows int
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT count(*) FROM oauth_store.userinfo_bearer_locators`).Scan(&rows); err != nil || rows != 0 {
		t.Fatal("forward history backfilled old hashes", err)
	}
	selected, child, store := bearerOIDCServices(t, f, signer, subjectKey)
	if out, err := selected.UserInfoSourceByBearer(f.ctx, oauth.UserInfoBearerRequest{AccessToken: oldAccess}); !errors.Is(err, oauth.ErrAccessDenied) || out.ClientID != "" {
		t.Fatal("legacy token invented a bearer locator", err)
	}
	if out, err := selected.UserInfoSource(f.ctx, oauth.UserInfoRequest{ClientID: first.ID, AccessToken: oldAccess}); err != nil || out.ExpectedSubject != oldClaims.ExpectedSubject {
		t.Fatal("opt-in stranded old client-bound UserInfo", err)
	}
	accessOne, refreshOne := issueBearerOIDCTokens(t, f, selected, first, firstBasic)
	var material [32]byte
	if _, err := rand.Read(material[:]); err != nil {
		t.Fatal(err)
	}
	next, err := oauth.NewTokenDigestKey(2, material[:])
	if err != nil {
		t.Fatal(err)
	}
	f.oauth.TokenKeys = append(f.oauth.TokenKeys, next)
	f.oauth.ActiveTokenKeyVersion = 2
	selected, child, store = bearerOIDCServices(t, f, signer, subjectKey)
	accessTwo, _ := issueBearerOIDCTokens(t, f, selected, second, secondBasic)
	for i, token := range []string{accessOne, accessTwo} {
		client := []oauth.Client{first, second}[i]
		start := f.oauth.Protocol.Clock.Now()
		started := time.Now()
		bare, err := selected.UserInfoSourceByBearer(f.ctx, oauth.UserInfoBearerRequest{AccessToken: token})
		t.Logf("native bearer UserInfo: %s", time.Since(started))
		finished := f.oauth.Protocol.Clock.Now()
		if err != nil {
			t.Fatal("current bearer authority was denied", err)
		}
		if bare.ClientID != client.ID {
			t.Fatal("bearer did not locate its exact registered owner")
		}
		if bare.ExpectedSubject == "" {
			t.Fatal("bearer authority omitted its original subject")
		}
		// The reader starts its authority window inside the call, after start.
		// Use the same configured clock and a post-call upper bound rather than
		// rejecting valid call-entry time as an apparent deadline extension.
		if !bare.AuthorityExpiresAt.After(start) || bare.AuthorityExpiresAt.After(finished.Add(20*time.Second)) || bare.AuthorityExpiresAt.After(bare.ExpiresAt) {
			t.Fatal("bearer authority exceeded its observation or token-expiry bound")
		}
		started = time.Now()
		bound, err := selected.UserInfoSource(f.ctx, oauth.UserInfoRequest{ClientID: client.ID, AccessToken: token})
		t.Logf("native client-bound UserInfo: %s", time.Since(started))
		if err != nil || bound.ExpectedSubject != bare.ExpectedSubject || !bound.ExpiresAt.Equal(bare.ExpiresAt) {
			t.Fatal("bearer projection diverged from client-bound authority", err)
		}
		info, err := child.UserInfoByBearer(f.ctx, oauth.UserInfoBearerRequest{AccessToken: token})
		if err != nil || info.Subject != bound.ExpectedSubject {
			t.Fatal("real OIDC child did not preserve the exact bearer owner's subject", err)
		}
		if out, err := legacy.UserInfoSourceByBearer(f.ctx, oauth.UserInfoBearerRequest{AccessToken: token}); !errors.Is(err, oauth.ErrAccessDenied) || out.ClientID != "" {
			t.Fatal("existing constructor enabled bearer-only profile", err)
		}
	}
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT count(*) FROM oauth_store.userinfo_bearer_locators`).Scan(&rows); err != nil || rows != 2 {
		t.Fatal("non-access artifact received a locator", err)
	}
	for _, token := range []string{oldRefresh, refreshOne} {
		if out, err := store.UserInfoByBearer(f.ctx, oauth.UserInfoBearerRequest{AccessToken: token}); !errors.Is(err, oauth.ErrAccessDenied) || out.ClientID != "" {
			t.Fatal("refresh bearer supplied UserInfo authority", err)
		}
	}
	started := time.Now()
	rotated, err := selected.Token(f.ctx, oauth.TokenRequest{GrantType: oauth.RefreshTokenGrant, ClientID: first.ID, ClientAuthentication: firstBasic, RefreshToken: oldRefresh, Network: "192.0.2.1"})
	if err != nil {
		t.Fatal("ordinary legacy refresh could not gain a locator", err)
	}
	t.Logf("native refresh with locator insertion: %s", time.Since(started))
	refreshedAccess, err := rotated.AccessToken.Reveal()
	if err != nil {
		t.Fatal(err)
	}
	if out, err := selected.UserInfoSourceByBearer(f.ctx, oauth.UserInfoBearerRequest{AccessToken: refreshedAccess}); err != nil || out.ClientID != first.ID || out.ExpectedSubject != oldClaims.ExpectedSubject {
		t.Fatal("normal refresh changed subject or lacked durable locator", err)
	}
	if info, err := child.UserInfoByBearer(f.ctx, oauth.UserInfoBearerRequest{AccessToken: refreshedAccess}); err != nil || info.Subject != oldClaims.ExpectedSubject {
		t.Fatal("real OIDC child lost the normal-refresh bearer locator", err)
	}
	list := ownConsentCommand(t, f, oauth.ConsentEnumerate, "", 0).Input()
	list.Limit = 2
	command, err := oauth.NewConsentCommand(list)
	if err != nil {
		t.Fatal(err)
	}
	listed, err := selected.ConsentList(f.ctx, oauth.ConsentListRequest{Consent: command})
	if err != nil || len(listed.Page.Items()) != 2 || listed.NextCursor.String() != "" {
		t.Fatal("expected current consent for both registrations", err)
	}
	removed := false
	for _, consent := range listed.Page.Items() {
		if consent.ClientID() == first.ID {
			out, err := selected.ConsentDelete(f.ctx, oauth.ConsentDeleteRequest{Consent: ownConsentCommand(t, f, oauth.ConsentRemove, consent.ID(), consent.Version())})
			if err != nil || !out.Deleted {
				t.Fatal("current consent revocation failed", err)
			}
			removed = true
		}
	}
	if !removed {
		t.Fatal("first client's actual consent was absent")
	}
	if out, err := selected.UserInfoSourceByBearer(f.ctx, oauth.UserInfoBearerRequest{AccessToken: refreshedAccess}); err == nil || out.ClientID != "" {
		t.Fatal("locator bypassed current consent withdrawal")
	}
	if out, err := selected.UserInfoSourceByBearer(f.ctx, oauth.UserInfoBearerRequest{AccessToken: accessTwo}); err != nil || out.ClientID != second.ID {
		t.Fatal("another client's consent was withdrawn", err)
	}
	f.changePassword()
	if out, err := selected.UserInfoSourceByBearer(f.ctx, oauth.UserInfoBearerRequest{AccessToken: accessTwo}); err == nil || out.ClientID != "" {
		t.Fatal("locator cached withdrawn source-credential authority")
	}
}

func TestNativeBearerUserInfoLocatorUsesOriginalCommit(t *testing.T) {
	for _, rollback := range []bool{true, false} {
		t.Run(map[bool]string{true: "rollback", false: "lost-acknowledgement"}[rollback], func(t *testing.T) {
			fault := &oauthCommitFault{before: rollback}
			f := passwordFixture(t, fault)
			signer, subjectKey := managedConfidentialOIDCFixture(t, &f, false)
			f.oauth.Protocol.ManagedClients.ConfidentialOIDC = true
			installUserInfoBearer(t, f)
			service, _, store := bearerOIDCServices(t, f, signer, subjectKey)
			client, basic := bearerOIDCClient(t, f, service, "bearer-commit")
			code, verifier := confidentialCodeScopes(t, f, service, client, []string{"openid"})
			request := oauth.TokenRequest{GrantType: oauth.AuthorizationCodeGrant, ClientID: client.ID, ClientAuthentication: basic, Code: code, CodeVerifier: verifier, RedirectURI: client.Redirects[0], Network: "192.0.2.1"}
			fault.armed.Store(true)
			out, err := service.Token(f.ctx, request)
			if !fault.hit.Load() || err == nil || out.Outcome != identity.CommitOutcomeUnknown {
				t.Fatal("actual original commit fault was not reached", err)
			}
			if _, err := out.AccessToken.Reveal(); err == nil {
				t.Fatal("unknown commitment disclosed an access bearer")
			}
			var locators, artifacts int
			if err := f.pool.Raw().QueryRow(f.ctx, `SELECT count(*) FROM oauth_store.userinfo_bearer_locators`).Scan(&locators); err != nil {
				t.Fatal(err)
			}
			if err := f.pool.Raw().QueryRow(f.ctx, `SELECT count(*) FROM oauth_store.artifacts WHERE kind=3`).Scan(&artifacts); err != nil {
				t.Fatal(err)
			}
			want := 1
			if rollback {
				want = 0
			}
			if locators != want || artifacts != want {
				t.Fatal("locator and artifact did not share the original transaction")
			}
			recovered, err := store.Recover(f.ctx, oauthpostgres.RecoveryRequest{OperationID: "identity.oauth-server.token", CommandID: out.CommandID, ClientID: client.ID, Token: code, ClientAuthentication: basic})
			if err != nil || recovered.CommandID != out.CommandID {
				t.Fatal("locator introduced separate recovery authority", err)
			}
		})
	}
}
