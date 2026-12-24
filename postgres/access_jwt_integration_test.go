//go:build integration && oauthflow

package oauthpostgres_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
	migrationdb "github.com/faustbrian/go-migrations/v3/postgres"
	oauth "github.com/faustbrian/go-oauth-server"
	oauthpostgres "github.com/faustbrian/go-oauth-server/postgres"
	"github.com/jackc/pgx/v5/stdlib"
)

// installAccessSigningSchema appends the public signing lifecycle after the
// consent history, as a JWT access composition must before signing.
func installAccessSigningSchema(t *testing.T, f authenticatedPasswordFixture) {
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
	source := oauthpostgres.SigningMigrationSource{Base: oauthpostgres.ConsentMigrationSource{Base: oauthpostgres.MigrationSource{Schema: "oauth_store", Version: 7000}, Schema: "oauth_store", Version: 7002}, Schema: "oauth_store", Version: 7003}
	runner, err := migrations.NewRunner(source, backend)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := runner.Up(f.ctx); err != nil {
		t.Fatal("access signing migration failed", err)
	}
}

// jwtAccessFixture selects RFC 9068 JWT access for the configured
// confidential client over the native store, with an installed, published
// and active ES256 key.
func jwtAccessFixture(t *testing.T) (authenticatedPasswordFixture, oauth.Client, oauth.ClientAuthentication, *oauth.SigningService) {
	t.Helper()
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
		t.Fatal("native JWT access store", err)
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
	return f, client, basic, signer
}

func decodeAccessJWT(t *testing.T, wire string) (map[string]string, map[string]any) {
	t.Helper()
	parts := strings.Split(wire, ".")
	if len(parts) != 3 {
		t.Fatal("access token is not a compact JWS")
	}
	var header map[string]string
	var claims map[string]any
	h, _ := base64.RawURLEncoding.DecodeString(parts[0])
	c, _ := base64.RawURLEncoding.DecodeString(parts[1])
	if json.Unmarshal(h, &header) != nil || json.Unmarshal(c, &claims) != nil {
		t.Fatal("access JWT segments do not decode")
	}
	return header, claims
}

// The native token Work issues an at+jwt bound to the durable grant: its jti
// is the grant's opaque identity, its exp is the durable expiry, and every
// native lookup accepts the JWT while revocation still wins before exp.
func TestNativeJWTAccessIssuesVerifiesAndRevokes(t *testing.T) {
	f, client, basic, signer := jwtAccessFixture(t)
	other, _, otherBasic := addNamedConfidentialClient(t, &f, "confidential-other", "https://other-confidential.example/callback")
	service, err := oauthpostgres.NewService(f.pool, f.oauth, f.keys)
	if err != nil {
		t.Fatal(err)
	}
	started := time.Now()
	access, refresh := issuedConfidentialTokens(t, f, service, client, basic)
	otherAccess, _ := issuedConfidentialTokens(t, f, service, other, otherBasic)
	header, claims := decodeAccessJWT(t, access)
	if header["typ"] != "at+jwt" || header["alg"] != "ES256" || header["kid"] != "access-initial" || claims["iss"] != f.oauth.Protocol.Issuer.String() ||
		claims["client_id"] != client.ID || claims["scope"] != "identity:read" || claims["sub"] == "" {
		t.Fatal("issued access JWT header or claims", header, claims)
	}
	aud, _ := claims["aud"].([]any)
	if len(aud) != 1 || aud[0] != client.Resource {
		t.Fatal("access JWT audience", claims["aud"])
	}
	exp, _ := claims["exp"].(float64)
	if time.Unix(int64(exp), 0).After(started.Add(f.oauth.Protocol.AccessTTL+time.Second)) || !time.Unix(int64(exp), 0).After(started) {
		t.Fatal("access JWT expiry outside AccessTTL", exp)
	}
	verified, err := signer.VerifyAccessJWT(f.ctx, access)
	if err != nil || verified.Claims().JTI == "" {
		t.Fatal("issued access JWT does not verify with the published key", err)
	}
	if strings.Count(refresh, ".") != 0 {
		t.Fatal("refresh token must stay opaque")
	}

	introspected, err := service.Introspect(f.ctx, oauth.IntrospectRequest{ClientID: client.ID, ClientAuthentication: basic, Token: access})
	if err != nil || !introspected.Active || introspected.ClientID != client.ID {
		t.Fatal("JWT access not active in native introspection", err)
	}
	// No JWT access token carries a raw internal user ID: without an OIDC
	// projection the sub is the keyed opaque subject, and introspection
	// reports exactly the sub the token carries.
	var user string
	if err := f.pool.Raw().QueryRow(f.ctx, "SELECT DISTINCT user_id FROM oauth_store.grants").Scan(&user); err != nil || user == "" {
		t.Fatal("grant user unavailable", err)
	}
	sub, _ := claims["sub"].(string)
	if sub == "" || sub == user || strings.Contains(sub, user) || len(sub) != 43 || introspected.Subject != sub {
		t.Fatal("JWT access sub is raw, unkeyed or disagrees with introspection", sub, introspected.Subject)
	}
	// Introspecting the opaque refresh token reports the same keyed sub.
	if out, err := service.Introspect(f.ctx, oauth.IntrospectRequest{ClientID: client.ID, ClientAuthentication: basic, Token: refresh}); err != nil || !out.Active || out.Subject != sub {
		t.Fatal("refresh introspection sub is raw or differs from the access sub", out.Subject, err)
	}
	// The jti alone is the durable identity, not a second credential.
	if out, err := service.Introspect(f.ctx, oauth.IntrospectRequest{ClientID: client.ID, ClientAuthentication: basic, Token: verified.Claims().JTI}); err != nil || out.Active {
		t.Fatal("bare jti accepted as JWT-profile access", err)
	}
	tampered := access[:len(access)-2] + "AA"
	if out, err := service.Introspect(f.ctx, oauth.IntrospectRequest{ClientID: client.ID, ClientAuthentication: basic, Token: tampered}); err != nil || out.Active {
		t.Fatal("tampered JWT access active", err)
	}

	verifier, err := oauthpostgres.NewResourceVerifier(f.pool, f.oauth, f.keys, resourcePolicy(f, client))
	if err != nil {
		t.Fatal(err)
	}
	principal, err := verifier.Verify(f.ctx, oauth.ResourceVerifyRequest{AccessToken: access, Scope: "identity:read"})
	if err != nil || principal.Subject() == "" || principal.Resource() != client.Resource {
		t.Fatal("native resource verifier rejected JWT access", err)
	}
	requireInvalidResource(t, verifier, f.ctx, verified.Claims().JTI)
	// The jti digests in its own domain: even a store over the same database
	// in the opaque profile cannot accept it as an opaque bearer.
	opaque := f.oauth
	opaque.Protocol.AccessFormat, opaque.AccessSigning = oauth.AccessFormatOpaque, nil
	opaqueService, err := oauthpostgres.NewService(f.pool, opaque, f.keys)
	if err != nil {
		t.Fatal(err)
	}
	if out, err := opaqueService.Introspect(f.ctx, oauth.IntrospectRequest{ClientID: client.ID, ClientAuthentication: basic, Token: verified.Claims().JTI}); err != nil || out.Active {
		t.Fatal("jti accepted as an opaque bearer by an opaque-profile store", err)
	}
	opaqueVerifier, err := oauthpostgres.NewResourceVerifier(f.pool, opaque, f.keys, resourcePolicy(f, client))
	if err != nil {
		t.Fatal(err)
	}
	requireInvalidResource(t, opaqueVerifier, f.ctx, verified.Claims().JTI)
	// Another client's genuine JWT is neither visible to nor revocable by
	// this client; it stays active for its own client.
	if out, err := service.Introspect(f.ctx, oauth.IntrospectRequest{ClientID: client.ID, ClientAuthentication: basic, Token: otherAccess}); err != nil || out.Active {
		t.Fatal("another client's JWT active at this client's introspection", err)
	}
	if _, err := service.Revoke(f.ctx, oauth.RevokeRequest{ClientID: client.ID, Token: otherAccess, Network: "192.0.2.1", ClientAuthentication: basic}); err != nil && !errors.Is(err, oauth.ErrInvalidRequest) && !errors.Is(err, oauth.ErrInvalidGrant) {
		t.Fatal("cross-client JWT revoke failed unexpectedly", err)
	}
	if out, err := service.Introspect(f.ctx, oauth.IntrospectRequest{ClientID: other.ID, ClientAuthentication: otherBasic, Token: otherAccess}); err != nil || !out.Active {
		t.Fatal("another client revoked this client's JWT", err)
	}
	// Genuinely signed JWTs for the real jti are refused when the audience,
	// the issuer or the JWT's own exp do not match, though the grant is live.
	forged := func(change func(*oauth.AccessJWTClaims)) string {
		t.Helper()
		c := verified.Claims()
		c.IssuedAt = time.Now().Truncate(time.Second)
		c.ExpiresAt = c.IssuedAt.Add(time.Minute)
		change(&c)
		wire, _, err := signer.SignAccessJWT(f.ctx, c)
		if err != nil {
			t.Fatal("sign forged-claim access JWT", err)
		}
		out, err := wire.Reveal()
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	otherIssuer, err := oauth.NewIssuer("https://other-issuer.example")
	if err != nil {
		t.Fatal(err)
	}
	mismatched := map[string]string{
		"audience mismatch": forged(func(c *oauth.AccessJWTClaims) { c.Audience = []string{"https://other-resource.example"} }),
		"issuer mismatch":   forged(func(c *oauth.AccessJWTClaims) { c.Issuer = otherIssuer }),
	}
	shortLived := forged(func(c *oauth.AccessJWTClaims) { c.ExpiresAt = c.IssuedAt.Add(2 * time.Second) })
	time.Sleep(time.Until(time.Now().Truncate(time.Second).Add(3 * time.Second)))
	mismatched["expired but unrevoked"] = shortLived
	for name, wire := range mismatched {
		if out, err := service.Introspect(f.ctx, oauth.IntrospectRequest{ClientID: client.ID, ClientAuthentication: basic, Token: wire}); err != nil || out.Active {
			t.Fatal("mismatched JWT active at introspection", name, err)
		}
		requireInvalidResource(t, verifier, f.ctx, wire)
	}
	if out, err := service.Introspect(f.ctx, oauth.IntrospectRequest{ClientID: client.ID, ClientAuthentication: basic, Token: access}); err != nil || !out.Active {
		t.Fatal("genuine JWT lost while its grant is live", err)
	}
	// Revoking the jti as an opaque bearer, in either profile, revokes nothing:
	// the real JWT stays active at introspection and the resource verifier.
	for name, revoker := range map[string]*oauth.Service{"jwt profile": service, "opaque profile": opaqueService} {
		if _, err := revoker.Revoke(f.ctx, oauth.RevokeRequest{ClientID: client.ID, Token: verified.Claims().JTI, Network: "192.0.2.1", ClientAuthentication: basic}); err != nil && !errors.Is(err, oauth.ErrInvalidRequest) && !errors.Is(err, oauth.ErrInvalidGrant) {
			t.Fatal("jti revoke failed unexpectedly", name, err)
		}
		if out, err := service.Introspect(f.ctx, oauth.IntrospectRequest{ClientID: client.ID, ClientAuthentication: basic, Token: access}); err != nil || !out.Active {
			t.Fatal("jti presented as an opaque bearer revoked the JWT grant", name, err)
		}
		if _, err := verifier.Verify(f.ctx, oauth.ResourceVerifyRequest{AccessToken: access, Scope: "identity:read"}); err != nil {
			t.Fatal("jti presented as an opaque bearer revoked the JWT grant at the resource", name, err)
		}
	}

	if _, err := service.Revoke(f.ctx, oauth.RevokeRequest{ClientID: client.ID, Token: access, Network: "192.0.2.1", ClientAuthentication: basic}); err != nil {
		t.Fatal("revoke JWT access", err)
	}
	requireInvalidResource(t, verifier, f.ctx, access)
	if out, err := service.Introspect(f.ctx, oauth.IntrospectRequest{ClientID: client.ID, ClientAuthentication: basic, Token: access}); err != nil || out.Active {
		t.Fatal("revoked JWT access still active before exp", err)
	}

	rotated, err := service.Token(f.ctx, oauth.TokenRequest{GrantType: oauth.RefreshTokenGrant, ClientID: client.ID, ClientAuthentication: basic, RefreshToken: refresh, Network: "192.0.2.1"})
	if err != nil || rotated.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("refresh rotation in JWT profile", err)
	}
	next, err := rotated.AccessToken.Reveal()
	if err != nil {
		t.Fatal(err)
	}
	if _, nextClaims := decodeAccessJWT(t, next); nextClaims["jti"] == claims["jti"] {
		t.Fatal("rotated access reused the jti")
	}
	if p, err := verifier.Verify(f.ctx, oauth.ResourceVerifyRequest{AccessToken: next, Scope: "identity:read"}); err != nil || p.Subject() == "" {
		t.Fatal("rotated JWT access rejected", err)
	}
}

// A JWT access store needs its signing authority, and an opaque store refuses
// one, so the two formats never mix silently.
func TestNativeJWTAccessRequiresExactlyItsSigningAuthority(t *testing.T) {
	f := passwordFixture(t)
	authority, err := oauth.NewSigningAuthority(f.oauth.Protocol.Clock, f.oauth.Protocol.AccessTTL)
	if err != nil {
		t.Fatal(err)
	}
	jwt := f.oauth
	jwt.Protocol.AccessFormat = oauth.AccessFormatJWT
	if _, err := oauthpostgres.NewStore(f.pool, jwt, f.keys); !errors.Is(err, oauth.ErrInvalidRequest) {
		t.Fatal("JWT access store without signing authority", err)
	}
	opaque := f.oauth
	opaque.AccessSigning = authority
	if _, err := oauthpostgres.NewStore(f.pool, opaque, f.keys); !errors.Is(err, oauth.ErrInvalidRequest) {
		t.Fatal("opaque access store with an access signing authority", err)
	}
	jwt.AccessSigning = authority
	if _, err := oauthpostgres.NewStore(f.pool, jwt, f.keys); err != nil {
		t.Fatal("JWT access store with its authority", err)
	}

	// A store that can emit a subject (JWT access or introspection) requires
	// its bound subject source, and the keyed source its dedicated key.
	for name, config := range map[string]oauthpostgres.Config{"jwt": jwt, "introspection": f.oauth} {
		if name == "introspection" {
			config.Protocol.OwningClientIntrospection = true
		}
		noKey := config
		noKey.AccessSubjectKey = [32]byte{}
		if _, err := oauthpostgres.NewStore(f.pool, noKey, f.keys); !errors.Is(err, oauth.ErrInvalidRequest) {
			t.Fatal("keyed subject source composed without AccessSubjectKey", name, err)
		}
		noSource := config
		noSource.AccessSubjectSource = 0
		if _, err := oauthpostgres.NewStore(f.pool, noSource, f.keys); !errors.Is(err, oauth.ErrInvalidRequest) {
			t.Fatal("store that can emit a subject composed without AccessSubjectSource", name, err)
		}
	}
	if !slices.Contains([]oauth.AccessFormat{oauth.AccessFormatOpaque, oauth.AccessFormatJWT}, f.oauth.Protocol.AccessFormat) {
		t.Fatal("fixture access format unset")
	}
}

// opaqueSubject reports whether an externally visible sub is a keyed or
// projected opaque subject rather than the raw internal user ID.
func opaqueSubject(subject, user string) bool {
	return len(subject) == 43 && subject != user && !strings.Contains(subject, user)
}
