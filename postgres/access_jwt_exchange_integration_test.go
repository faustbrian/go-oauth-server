//go:build integration && oauthflow

package oauthpostgres_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"testing"

	identity "github.com/faustbrian/go-identity"
	oauth "github.com/faustbrian/go-oauth-server"
	oauthpostgres "github.com/faustbrian/go-oauth-server/postgres"
)

// RFC 8693 exchange in the JWT profile accepts a genuine JWT access subject
// and issues a JWT child, while a bare jti and an opaque subject (a real
// refresh token) are refused without issuing anything.
func TestNativeJWTAccessHumanExchange(t *testing.T) {
	f := passwordFixture(t)
	enableConsentManagement(t, &f)
	installAccessSigningSchema(t, f)
	client, _, basic := addConfiguredConfidentialClient(t, &f)
	f.oauth.Protocol.OwningClientIntrospection = true
	f.oauth.Protocol.AccessFormat = oauth.AccessFormatJWT
	authority, err := oauth.NewSigningAuthority(f.oauth.Protocol.Clock, f.oauth.Protocol.AccessTTL)
	if err != nil {
		t.Fatal(err)
	}
	f.oauth.AccessSigning = authority
	store, err := oauthpostgres.NewStore(f.pool, f.oauth, f.keys)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := oauth.NewSigningService(authority, store)
	if err != nil {
		t.Fatal(err)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if err := signer.Install(f.ctx, "access-initial", key); err != nil {
		t.Fatal(err)
	}
	if _, err := signer.PublicKeys(f.ctx); err != nil {
		t.Fatal(err)
	}
	if err := signer.Activate(f.ctx, "access-initial"); err != nil {
		t.Fatal(err)
	}
	original, err := oauthpostgres.NewService(f.pool, f.oauth, f.keys)
	if err != nil {
		t.Fatal(err)
	}
	source, refresh := issuedConfidentialTokens(t, f, original, client, basic)
	installHumanCodeHistory(t, &f, oauthpostgres.SigningMigrationSource{Base: oauthpostgres.ConsentMigrationSource{Base: oauthpostgres.MigrationSource{Schema: "oauth_store", Version: 7000}, Schema: "oauth_store", Version: 7002}, Schema: "oauth_store", Version: 7003}, 7004)
	selectHumanCodeExchange(&f, &client)
	exchanging, err := oauthpostgres.NewStore(f.pool, f.oauth, f.keys)
	if err != nil {
		t.Fatal(err)
	}
	if err := exchanging.BootstrapHumanCodeExchangeClient(f.ctx, oauth.IntrospectRequest{ClientID: client.ID, ClientAuthentication: basic, Token: source}); err != nil {
		t.Fatal("bootstrap from a JWT access source", err)
	}
	service, err := oauthpostgres.NewService(f.pool, f.oauth, f.keys)
	if err != nil {
		t.Fatal(err)
	}
	verified, err := signer.VerifyAccessJWT(f.ctx, source)
	if err != nil {
		t.Fatal(err)
	}
	for name, subject := range map[string]string{"bare jti": verified.Claims().JTI, "opaque refresh subject": refresh} {
		if out, err := service.Token(f.ctx, humanExchangeRequest(client, basic, subject)); err == nil || out.AccessToken != (oauth.Token{}) {
			t.Fatal("exchange accepted a non-JWT subject in the JWT profile", name, err)
		}
	}
	out, err := service.Token(f.ctx, humanExchangeRequest(client, basic, source))
	if err != nil || out.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("exchange refused a genuine JWT access subject", err)
	}
	child, err := out.AccessToken.Reveal()
	if err != nil {
		t.Fatal(err)
	}
	if _, claims := decodeAccessJWT(t, child); claims["jti"] == verified.Claims().JTI || claims["client_id"] != client.ID {
		t.Fatal("exchange child is not a fresh JWT for the client", claims)
	}
	if active, err := service.Introspect(f.ctx, oauth.IntrospectRequest{ClientID: client.ID, ClientAuthentication: basic, Token: child}); err != nil || !active.Active {
		t.Fatal("JWT exchange child inactive", err)
	}
}
