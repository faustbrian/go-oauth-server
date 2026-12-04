//go:build integration && oauthflow

package oauthpostgres_test

import (
	"testing"
	"time"

	oauth "github.com/faustbrian/go-oauth-server"
	oauthpostgres "github.com/faustbrian/go-oauth-server/postgres"
)

func TestNativeSessionAccessVerifierAcceptsOAuthOnlyStore(t *testing.T) {
	f := passwordFixture(t)
	f.oauth.ConsentManagement = true
	configurePrivateProofFixturePolicy(t, &f)
	protocol := f.oauth.Protocol
	if protocol.Discovery.Enabled || protocol.ManagedClients != nil || len(protocol.OIDCScopes.Scopes()) != 0 {
		t.Fatal("the fixture must select only the configured OAuth browser client")
	}
	store, err := oauthpostgres.NewStore(f.pool, f.oauth, f.keys)
	if err != nil {
		t.Fatal("construct OAuth-only primary store", err)
	}
	proofs, _, _ := privateProofServiceFixture(t, f, store)
	signing, err := oauth.NewSigningAuthority(protocol.Clock, protocol.AccessTTL)
	if err != nil {
		t.Fatal("construct native signing authority", err)
	}
	access, err := oauthpostgres.NewSessionAccessService(proofs, oauthpostgres.SessionAccessConfig{
		Signing: signing, Lifetime: time.Second, SubjectKey: [32]byte{0xd7},
		CurrentDigestVersion: 1, DigestKeys: map[uint32][32]byte{1: {0xb8}},
	})
	if err != nil {
		t.Fatal("construct private session access", err)
	}
	scopes, err := oauth.NewScopeCatalog([]string{"identity:read"})
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := oauthpostgres.NewSessionAccessResourceVerifier(access, oauth.ResourceVerificationConfig{
		Issuer: protocol.Issuer, Environment: protocol.Environment, TenantID: f.tenant,
		ClientID: "public-web", ClientVersion: 1, Resource: protocol.Resource, Scopes: scopes, MaximumDuration: time.Second,
	})
	if err != nil || verifier == nil {
		t.Fatal("private verification required an unrelated OIDC or exchange profile", err)
	}
}
