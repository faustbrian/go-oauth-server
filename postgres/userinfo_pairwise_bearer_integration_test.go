//go:build integration && oauthflow

package oauthpostgres_test

import (
	"errors"
	"testing"
	"time"

	"github.com/faustbrian/go-clock"
	migrations "github.com/faustbrian/go-migrations/v3"
	migrationdb "github.com/faustbrian/go-migrations/v3/postgres"
	oauth "github.com/faustbrian/go-oauth-server"
	op "github.com/faustbrian/go-oauth-server/oidc"
	oauthpostgres "github.com/faustbrian/go-oauth-server/postgres"
	"github.com/jackc/pgx/v5/stdlib"
)

func installPairwiseAfterUserInfoBearer(t *testing.T, f authenticatedPasswordFixture) {
	t.Helper()
	installUserInfoBearer(t, f)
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
	source = oauthpostgres.ClientRotationMigrationSource{Base: source, Schema: "oauth_store", Version: 7004}
	source = oauthpostgres.SigningMigrationSource{Base: source, Schema: "oauth_store", Version: 7005}
	source = oauthpostgres.UserInfoBearerMigrationSource{Base: source, Schema: "oauth_store", Version: 7006}
	source = oauthpostgres.PairwiseMigrationSource{Base: source, Schema: "oauth_store", Version: 7007}
	runner, err := migrations.NewRunner(source, backend)
	if err != nil {
		t.Fatal("combined bearer and pairwise migration source invalid", err)
	}
	installed, err := runner.Up(f.ctx)
	if err != nil || len(installed.Records()) != 1 {
		t.Fatal("pairwise forward installation after bearer locator failed", err)
	}
	replayed, err := runner.Up(f.ctx)
	if err != nil || len(replayed.Records()) != 0 {
		t.Fatal("combined bearer and pairwise history was not stable", err)
	}
}

func TestNativePairwiseBearerUserInfoMatchesIndependentTokenSubjects(t *testing.T) {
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
	policy := randomPairwisePolicy(t, f, 1)
	store, err := oauthpostgres.NewPairwiseBearerUserInfoStore(f.pool, f.oauth, f.keys)
	if err != nil {
		t.Fatal("pairwise bearer store selection failed", err)
	}
	core, err := oauth.NewService(f.oauth.Protocol, oauth.Dependencies{Sessions: f.sessions, Store: store, Clients: store})
	if err != nil {
		t.Fatal(err)
	}
	issuer := f.oauth.Protocol.Issuer.String()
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
		t.Fatal("trusted pairwise subject custody installation failed", err)
	}
	if err := store.ActivateSubjectKey(f.ctx, "subjects", 1, 1); err != nil {
		t.Fatal("trusted pairwise subject custody activation failed", err)
	}
	defaultOnly, err := oauthpostgres.NewBearerUserInfoStore(f.pool, f.oauth, f.keys)
	if err != nil {
		t.Fatal(err)
	}

	subjects := make([]string, 3)
	for i, label := range []string{"bearer-pairwise-first", "bearer-pairwise-same-sector", "bearer-pairwise-other-sector"} {
		request := clientCreateRequest(t, f, label)
		request.Scopes, request.SubjectRegistration = []string{"openid"}, &registration
		if i == 2 {
			request.Redirects, request.SubjectRegistration = []string{"https://other.example/callback"}, &other
		}
		created, err := service.ClientCreate(f.ctx, request)
		if err != nil {
			t.Fatal("trusted managed pairwise registration failed", err)
		}
		if created.Client.Public || created.Client.AuthenticationMethod != "client_secret_basic" || created.Client.SubjectRegistration == nil || *created.Client.SubjectRegistration != *request.SubjectRegistration {
			t.Fatal("managed registration did not preserve the selected confidential pairwise contract")
		}
		secret, err := created.Secret.Reveal()
		if err != nil {
			t.Fatal("new confidential pairwise secret unavailable")
		}
		token, verified := consumeManagedPairwise(t, f, service, child, created.Client, secret, label+"-nonce")
		info, err := child.UserInfoByBearer(f.ctx, oauth.UserInfoBearerRequest{AccessToken: token.AccessToken})
		if err != nil || info.Subject != verified.Subject {
			t.Fatal("bearer UserInfo did not match the independently verified ID-token subject", err)
		}
		if info != (op.UserInfo{Subject: verified.Subject}) {
			t.Fatal("openid-only bearer UserInfo disclosed unselected claims")
		}
		if out, err := defaultOnly.UserInfoByBearer(f.ctx, oauth.UserInfoBearerRequest{AccessToken: token.AccessToken}); !errors.Is(err, oauth.ErrAccessDenied) || out.ClientID != "" {
			t.Fatal("existing default-only constructor enabled pairwise bearer UserInfo", err)
		}
		subjects[i] = info.Subject
	}
	if subjects[0] != subjects[1] || subjects[0] == subjects[2] {
		t.Fatal("bearer UserInfo lost same-sector subject stability or distinct-sector isolation")
	}
}
