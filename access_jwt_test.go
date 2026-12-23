package oauthserver_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	oauth "github.com/faustbrian/go-oauth-server"
)

func accessJWTSigner(t *testing.T, now time.Time) (*oauth.SigningService, *oauth.SigningAuthority, *sessionAccessSigningLifecycle) {
	t.Helper()
	authority, err := oauth.NewSigningAuthority(clockFunc(func() time.Time { return now }), 5*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	private, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil || authority.AddKey("access", private) != nil {
		t.Fatal("access key setup", err)
	}
	keys, err := authority.PublicKeys(t.Context())
	if err != nil || authority.Activate("access") != nil {
		t.Fatal("access key publication", err)
	}
	lifecycle := &sessionAccessSigningLifecycle{retainedVerificationKey: retainedVerificationKey{key: keys[0]}}
	signer, err := oauth.NewSigningService(authority, lifecycle)
	if err != nil {
		t.Fatal(err)
	}
	return signer, authority, lifecycle
}

func accessJWTClaims(t *testing.T, now time.Time) oauth.AccessJWTClaims {
	t.Helper()
	issuer, err := oauth.NewIssuer("https://issuer.example")
	if err != nil {
		t.Fatal(err)
	}
	jti, err := oauth.NewToken()
	if err != nil {
		t.Fatal(err)
	}
	wire, err := jti.Reveal()
	if err != nil {
		t.Fatal(err)
	}
	return oauth.AccessJWTClaims{Issuer: issuer, Subject: "user-1", Audience: []string{"https://resource.example"}, ClientID: "web-client",
		Scopes: []string{"identity:read", "identity:write"}, IssuedAt: now.Truncate(time.Second), ExpiresAt: now.Truncate(time.Second).Add(time.Minute), JTI: wire}
}

// An access JWT is an RFC 9068 at+jwt over the closed claim set; signing
// reserves its key until expiry, and verification returns the exact claims.
func TestAccessJWTSignsReservesAndVerifiesClosedClaims(t *testing.T) {
	now := time.Date(2026, 12, 23, 10, 0, 0, 0, time.UTC)
	signer, _, lifecycle := accessJWTSigner(t, now)
	claims := accessJWTClaims(t, now)
	token, kid, err := signer.SignAccessJWT(t.Context(), claims)
	if err != nil || kid != "access" || !lifecycle.reservedUntil.Equal(claims.ExpiresAt) {
		t.Fatal("access JWT signing or reservation", err, lifecycle.reservedUntil)
	}
	wire, err := token.Reveal()
	if err != nil {
		t.Fatal(err)
	}
	parts := strings.Split(wire, ".")
	header, err := base64.RawURLEncoding.DecodeString(parts[0])
	if len(parts) != 3 || err != nil || string(header) != `{"alg":"ES256","typ":"at+jwt","kid":"access"}` {
		t.Fatal("access JWT header", string(header))
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	var fields map[string]any
	if err != nil || json.Unmarshal(payload, &fields) != nil || len(fields) != 8 || fields["client_id"] != "web-client" || fields["scope"] != "identity:read identity:write" || fields["jti"] != claims.JTI {
		t.Fatal("access JWT claims", string(payload))
	}
	verified, err := signer.VerifyAccessJWT(t.Context(), wire)
	if err != nil || verified.KeyID() != "access" || !reflect.DeepEqual(verified.Claims(), claims) {
		t.Fatal("access JWT verification", err)
	}
	got := verified.Claims()
	got.Audience[0], got.Scopes[0] = "mutated", "mutated"
	if !reflect.DeepEqual(verified.Claims(), claims) {
		t.Fatal("verified claims alias caller memory")
	}
	workload := claims
	workload.Subject = oauth.ClientSubject(workload.ClientID)
	if _, _, err := signer.SignAccessJWT(t.Context(), workload); err != nil || workload.Subject != "client:web-client" {
		t.Fatal("workload access JWT with the namespaced client subject", err)
	}
}

// Other compact purposes and malformed claims are never access tokens.
func TestAccessJWTRejectsOtherPurposesAndInvalidClaims(t *testing.T) {
	now := time.Date(2026, 12, 23, 10, 0, 0, 0, time.UTC)
	signer, _, _ := accessJWTSigner(t, now)
	idToken, _, err := signer.SignCompact(t.Context(), []byte(`{"iss":"https://issuer.example","exp":1}`), now.Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	idWire, _ := idToken.Reveal()
	session, _, err := signer.SignSessionAccessJWT(t.Context(), []byte(`{"iss":"https://issuer.example"}`), now.Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	sessionWire, _ := session.Reveal()
	for name, wire := range map[string]string{"id token": idWire, "session access": sessionWire, "opaque": strings.Repeat("A", 43), "empty": ""} {
		if _, err := signer.VerifyAccessJWT(t.Context(), wire); err == nil {
			t.Fatal("non-access compact accepted as access JWT", name)
		}
	}
	access, _, err := signer.SignAccessJWT(t.Context(), accessJWTClaims(t, now))
	if err != nil {
		t.Fatal(err)
	}
	accessWire, _ := access.Reveal()
	if _, err := signer.VerifySessionAccessJWT(t.Context(), accessWire); err == nil {
		t.Fatal("access JWT accepted as session access")
	}
	if _, err := signer.VerifyCompact(t.Context(), accessWire); err == nil {
		t.Fatal("access JWT accepted as ID token")
	}
	for name, change := range map[string]func(*oauth.AccessJWTClaims){
		"no subject":           func(c *oauth.AccessJWTClaims) { c.Subject = "" },
		"other client subject": func(c *oauth.AccessJWTClaims) { c.Subject = oauth.ClientSubject("other-client") },
		"bare client prefix":   func(c *oauth.AccessJWTClaims) { c.Subject = "client:" },
		"colon in subject":     func(c *oauth.AccessJWTClaims) { c.Subject = "user:1" },
		"space in subject":     func(c *oauth.AccessJWTClaims) { c.Subject = "user 1" },
		"no audience":          func(c *oauth.AccessJWTClaims) { c.Audience = nil },
		"duplicate audience":   func(c *oauth.AccessJWTClaims) { c.Audience = []string{c.Audience[0], c.Audience[0]} },
		"path audience":        func(c *oauth.AccessJWTClaims) { c.Audience = []string{"https://resource.example/api"} },
		"opaque jti missing":   func(c *oauth.AccessJWTClaims) { c.JTI = "short" },
		"fractional expiry":    func(c *oauth.AccessJWTClaims) { c.ExpiresAt = c.ExpiresAt.Add(time.Millisecond) },
		"expiry before issue":  func(c *oauth.AccessJWTClaims) { c.ExpiresAt = c.IssuedAt },
		"unsorted scopes":      func(c *oauth.AccessJWTClaims) { c.Scopes = []string{"identity:write", "identity:read"} },
		"bad client":           func(c *oauth.AccessJWTClaims) { c.ClientID = "" },
		"expiry past signer":   func(c *oauth.AccessJWTClaims) { c.ExpiresAt = c.IssuedAt.Add(time.Hour) },
	} {
		claims := accessJWTClaims(t, now)
		change(&claims)
		if token, _, err := signer.SignAccessJWT(t.Context(), claims); err == nil || token != (oauth.Token{}) {
			t.Fatal("invalid access claims signed", name)
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, _, err := signer.SignAccessJWT(ctx, accessJWTClaims(t, now)); !errors.Is(err, context.Canceled) {
		t.Fatal("cancellation lost", err)
	}
}

// AccessFormat is required, and jwks_uri is advertised exactly for JWT access.
func TestAccessFormatRequiredAndJWKSAdvertisedOnlyForJWT(t *testing.T) {
	now := time.Now()
	base := coreConfig(t, now)
	missing := base
	missing.AccessFormat = 0
	if _, err := missing.Validated(); !errors.Is(err, oauth.ErrInvalidRequest) {
		t.Fatal("zero access format accepted")
	}
	unknown := base
	unknown.AccessFormat = 9
	if _, err := unknown.Validated(); !errors.Is(err, oauth.ErrInvalidRequest) {
		t.Fatal("unknown access format accepted")
	}
	issuer := base.Issuer.String()
	workload, _ := workloadCoreConfig(t)
	discovery := discoveryEndpoints()
	discovery.AuthorizationEndpoint = ""
	for name, row := range map[string]struct {
		format oauth.AccessFormat
		jwks   string
		valid  bool
	}{
		"opaque without jwks": {oauth.AccessFormatOpaque, "", true},
		"opaque with jwks":    {oauth.AccessFormatOpaque, issuer + "/.well-known/jwks.json", false},
		"jwt with jwks":       {oauth.AccessFormatJWT, issuer + "/.well-known/jwks.json", true},
		"jwt without jwks":    {oauth.AccessFormatJWT, "", false},
		"jwt foreign jwks":    {oauth.AccessFormatJWT, "https://other.example/.well-known/jwks.json", false},
	} {
		c := workload
		c.AccessFormat = row.format
		c.Discovery = discovery
		c.Discovery.JWKSURI = row.jwks
		service, err := oauth.NewService(c, oauth.Dependencies{Store: selectedIntrospectionStore{}})
		if (err == nil) != row.valid {
			t.Fatal("jwks_uri selection", name, err)
		}
		if err != nil {
			continue
		}
		out, err := service.DiscoveryOauth(t.Context(), oauth.DiscoveryOauthRequest{})
		document := out.Document()
		wire, marshalErr := json.Marshal(document)
		metadata, metadataErr := json.Marshal(out.Metadata)
		var decoded oauth.DiscoveryOauthDocument
		if err != nil || marshalErr != nil || metadataErr != nil || json.Unmarshal(wire, &decoded) != nil || !reflect.DeepEqual(decoded, document) || out.JWKSURI != row.jwks ||
			strings.Contains(string(wire), "jwks_uri") != (row.jwks != "") || strings.Contains(string(metadata), "jwks_uri") {
			t.Fatal("jwks_uri document", name, string(wire))
		}
	}
}

// An expiry outside the signing bound is refused before any reservation, so
// it cannot pin a key past the authority's maximum lifetime.
func TestAccessJWTInvalidExpiryReservesNoKey(t *testing.T) {
	now := time.Date(2026, 12, 23, 10, 0, 0, 0, time.UTC)
	signer, _, lifecycle := accessJWTSigner(t, now)
	for name, expires := range map[string]time.Time{"past signer bound": now.Add(10 * time.Minute), "already expired": now.Add(-time.Minute).Truncate(time.Second)} {
		claims := accessJWTClaims(t, now)
		claims.IssuedAt = expires.Add(-time.Second)
		claims.ExpiresAt = expires
		lifecycle.reservedUntil = time.Time{}
		if _, _, err := signer.SignAccessJWT(t.Context(), claims); !errors.Is(err, oauth.ErrInvalidRequest) || !lifecycle.reservedUntil.IsZero() {
			t.Fatal("invalid expiry signed or reserved a key", name, err, lifecycle.reservedUntil)
		}
	}
}

// The durable identity of a JWT access token digests in its own domain, so a
// jti presented as an opaque bearer never matches it.
func TestJWTAccessDigestsAreDomainSeparated(t *testing.T) {
	issuer, _ := oauth.NewIssuer("https://issuer.example")
	key, err := oauth.NewTokenDigestKey(1, []byte(strings.Repeat("k", 32)))
	if err != nil {
		t.Fatal(err)
	}
	token, err := oauth.NewToken()
	if err != nil {
		t.Fatal(err)
	}
	scope := oauth.TokenScope{Issuer: issuer, Environment: "test", ClientID: "web-client", Kind: oauth.TokenAccess}
	opaque, err := token.Digest(key, scope)
	if err != nil {
		t.Fatal(err)
	}
	scope.Format = oauth.AccessFormatOpaque
	explicit, err := token.Digest(key, scope)
	if err != nil || explicit != opaque {
		t.Fatal("explicit opaque format changed the opaque digest", err)
	}
	scope.Format = oauth.AccessFormatJWT
	jwt, err := token.Digest(key, scope)
	if err != nil || jwt == opaque {
		t.Fatal("JWT access digest shares the opaque domain", err)
	}
	refresh := scope
	refresh.Kind = oauth.TokenRefresh
	if _, err := token.Digest(key, refresh); !errors.Is(err, oauth.ErrInvalidRequest) {
		t.Fatal("JWT format accepted for a non-access token", err)
	}
	userinfo, err := token.UserInfoLookupDigest(key, issuer, "test")
	if err != nil {
		t.Fatal(err)
	}
	jwtUserinfo, err := token.JWTUserInfoLookupDigest(key, issuer, "test")
	if err != nil || jwtUserinfo == userinfo {
		t.Fatal("JWT userinfo lookup shares the opaque domain", err)
	}
}
