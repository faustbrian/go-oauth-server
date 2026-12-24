//go:build integration && oauthflow

package oauthpostgres_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"testing"

	migrations "github.com/faustbrian/go-migrations/v3"
	migrationdb "github.com/faustbrian/go-migrations/v3/postgres"
	oauth "github.com/faustbrian/go-oauth-server"
	oauthpostgres "github.com/faustbrian/go-oauth-server/postgres"
)

// A workload's JWT access sub and its introspection sub follow the one
// workload convention: the machine identity, never a user subject.
func TestNativeJWTWorkloadSubjectMatchesIntrospection(t *testing.T) {
	f := workloadFixture(t)
	backend, err := migrationdb.New(f.db)
	if err != nil {
		t.Fatal(err)
	}
	backend, err = backend.ForNamespace("oauth_server")
	if err != nil {
		t.Fatal(err)
	}
	source := oauthpostgres.SigningMigrationSource{Base: oauthpostgres.WorkloadMigrationSource{Base: oauthpostgres.MigrationSource{Schema: "oauth_store", Version: 7000}, Schema: "oauth_store", Version: 7001}, Schema: "oauth_store", Version: 7002}
	runner, err := migrations.NewRunner(source, backend)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := runner.Up(f.ctx); err != nil {
		t.Fatal("workload signing migration", err)
	}
	config := f.config
	config.Protocol.AccessFormat = oauth.AccessFormatJWT
	config.Protocol.OwningClientIntrospection = true
	authority, err := oauth.NewSigningAuthority(config.Protocol.Clock, config.Protocol.AccessTTL)
	if err != nil {
		t.Fatal(err)
	}
	config.AccessSigning = authority
	store, err := oauthpostgres.NewStore(f.pool, config, f.keys)
	if err != nil {
		t.Fatal("JWT workload store", err)
	}
	signer, err := oauth.NewSigningService(authority, store)
	if err != nil {
		t.Fatal(err)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if err := signer.Install(f.ctx, "workload-access", key); err != nil {
		t.Fatal(err)
	}
	if _, err := signer.PublicKeys(f.ctx); err != nil {
		t.Fatal(err)
	}
	if err := signer.Activate(f.ctx, "workload-access"); err != nil {
		t.Fatal(err)
	}
	service, err := oauthpostgres.NewService(f.pool, config, f.keys)
	if err != nil {
		t.Fatal(err)
	}
	issued, err := service.Token(f.ctx, workloadRequest(f))
	if err != nil {
		t.Fatal("JWT workload issuance", err)
	}
	wire, err := issued.AccessToken.Reveal()
	if err != nil {
		t.Fatal(err)
	}
	_, claims := decodeAccessJWT(t, wire)
	metadata, err := service.Introspect(f.ctx, oauth.IntrospectRequest{ClientID: f.client.ID, Token: wire, ClientAuthentication: f.credential})
	if err != nil || !metadata.Active || claims["sub"] != "oauth-worker" || metadata.Subject != "oauth-worker" {
		t.Fatal("JWT workload sub and introspection sub differ from the machine identity", claims["sub"], metadata.Subject, err)
	}
}
