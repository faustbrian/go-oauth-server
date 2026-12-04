package oauthserver_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	oauthserver "github.com/faustbrian/go-oauth-server"
)

func TestOAuthTokenOwnsRevealOnceWithoutLeaking(t *testing.T) {
	token, err := oauthserver.NewToken()
	if err != nil {
		t.Fatal(err)
	}
	copy := token
	wire, err := token.Reveal()
	if err != nil || len(wire) != 43 {
		t.Fatal("fresh owned token not revealed", err)
	}
	if again, err := copy.Reveal(); !errors.Is(err, oauthserver.ErrAlreadyRevealed) || again != "" {
		t.Fatal("copied custody revealed again")
	}
	if bytes.Contains([]byte(fmt.Sprintf("%#v %+v %s", token, token, token)), []byte(wire)) {
		t.Fatal("token disclosed in formatting")
	}
	if _, err := json.Marshal(token); err == nil {
		t.Fatal("token automatically serialized")
	}
	parsed, err := oauthserver.ParseToken(wire)
	if err != nil {
		t.Fatal("possessed wire cannot be explicitly parsed", err)
	}
	var successes atomic.Uint32
	var wait sync.WaitGroup
	for range 8 {
		wait.Go(func() {
			if _, err := parsed.Reveal(); err == nil {
				successes.Add(1)
			}
		})
	}
	wait.Wait()
	if successes.Load() != 1 {
		t.Fatal("concurrent copies do not share one delivery permission")
	}
}

func TestOAuthTokenLookupIsKeyedAndPurposeIssuerClientBound(t *testing.T) {
	key, err := oauthserver.NewTokenDigestKey(3, bytes.Repeat([]byte{7}, 32))
	if err != nil {
		t.Fatal(err)
	}
	token, err := oauthserver.ParseToken(strings.Repeat("A", 43))
	if err != nil {
		t.Fatal(err)
	}
	issuer, _ := oauthserver.NewIssuer("https://issuer.example")
	scope := oauthserver.TokenScope{Issuer: issuer, Environment: "test", ClientID: "client", Kind: oauthserver.TokenCode}
	original, err := token.Digest(key, scope)
	if err != nil || original.KeyVersion != 3 || original.Sum == ([32]byte{}) {
		t.Fatal("invalid digest", err)
	}
	for _, mutate := range []func(*oauthserver.TokenScope){
		func(s *oauthserver.TokenScope) { s.Kind = oauthserver.TokenAccess },
		func(s *oauthserver.TokenScope) { s.Kind = oauthserver.TokenRefresh },
		func(s *oauthserver.TokenScope) { s.Kind = oauthserver.TokenContinuation },
		func(s *oauthserver.TokenScope) { s.Environment = "production" },
		func(s *oauthserver.TokenScope) { s.ClientID = "another-client" },
		func(s *oauthserver.TokenScope) { s.Issuer, _ = oauthserver.NewIssuer("https://other.example") },
	} {
		changed := scope
		mutate(&changed)
		got, err := token.Digest(key, changed)
		if err != nil || got.Sum == original.Sum {
			t.Fatal("lookup domains or authority scopes conflated")
		}
	}
	for _, wire := range []string{"", strings.Repeat("A", 42), strings.Repeat("A", 44), strings.Repeat("A", 42) + "B", strings.Repeat("A", 42) + "+"} {
		if _, err := oauthserver.ParseToken(wire); !errors.Is(err, oauthserver.ErrInvalidRequest) {
			t.Fatal("noncanonical or unbounded token parsed")
		}
	}
	if _, err := token.Digest(oauthserver.TokenDigestKey{}, scope); err == nil {
		t.Fatal("unkeyed OAuth lookup accepted")
	}
	if _, err := token.Digest(key, oauthserver.TokenScope{}); err == nil {
		t.Fatal("unbound OAuth lookup accepted")
	}
}

func TestOAuthUserInfoLocatorDigestIsSeparatedFromClientBoundLookup(t *testing.T) {
	key, _ := oauthserver.NewTokenDigestKey(3, bytes.Repeat([]byte{7}, 32))
	rotated, _ := oauthserver.NewTokenDigestKey(4, bytes.Repeat([]byte{7}, 32))
	issuer, _ := oauthserver.NewIssuer("https://issuer.example")
	otherIssuer, _ := oauthserver.NewIssuer("https://other.example")
	token, err := oauthserver.NewToken()
	if err != nil {
		t.Fatal(err)
	}
	locator, err := token.UserInfoLookupDigest(key, issuer, "test")
	if err != nil || locator.KeyVersion != 3 || locator.Sum == ([32]byte{}) {
		t.Fatal("configured UserInfo locator unavailable", err)
	}
	wire, err := token.Reveal()
	if err != nil {
		t.Fatal(err)
	}
	received, err := oauthserver.ParseToken(wire)
	if err != nil {
		t.Fatal(err)
	}
	repeated, err := received.UserInfoLookupDigest(key, issuer, "test")
	if err != nil || repeated != locator {
		t.Fatal("issued and possessed custody produced different locators", err)
	}
	clientBound, err := token.Digest(key, oauthserver.TokenScope{Issuer: issuer, Environment: "test", ClientID: "client", Kind: oauthserver.TokenAccess})
	if err != nil || clientBound.Sum == locator.Sum {
		t.Fatal("locator replaced the client-bound token commitment", err)
	}
	for _, scope := range []struct {
		key    oauthserver.TokenDigestKey
		issuer oauthserver.Issuer
		env    string
	}{{rotated, issuer, "test"}, {key, otherIssuer, "test"}, {key, issuer, "other"}} {
		changed, err := token.UserInfoLookupDigest(scope.key, scope.issuer, scope.env)
		if err != nil || changed.Sum == locator.Sum {
			t.Fatal("locator failed to bind key version, issuer or environment", err)
		}
	}
	if _, err := token.UserInfoLookupDigest(oauthserver.TokenDigestKey{}, issuer, "test"); !errors.Is(err, oauthserver.ErrInvalidRequest) {
		t.Fatal("unconfigured locator accepted", err)
	}
}
