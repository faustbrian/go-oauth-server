package oauthserver_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"reflect"
	"strings"
	"testing"
	"time"

	oauth "github.com/faustbrian/go-oauth-server"
)

func TestAuthorizationPreloginPreservesOwnedOriginalRequestAcrossNativeIssuance(t *testing.T) {
	selected, _, native, _, _, _ := preloginFixture(t)
	want := preloginRequest(native).Request
	native.onBegin = func(c *oauth.AuthorizationPreloginCommand) { c.Request.Scopes[0] = "identity:write" }
	_, wire, _ := beginPrelogin(t, selected, native)
	verified, err := native.signing.VerifyAuthorizationContext(t.Context(), wire)
	if err != nil {
		t.Fatal(err)
	}
	bound, err := verified.Bindings()
	if err != nil || !reflect.DeepEqual(bound.Request, want) {
		t.Fatal("native adapter changed signed original request", err)
	}
}

func TestAuthorizationPreloginContextPurposeAndCompleteTypedRequestBinding(t *testing.T) {
	selected, _, native, _, _, now := preloginFixture(t)
	_, wire, _ := beginPrelogin(t, selected, native)
	verified, err := native.signing.VerifyAuthorizationContext(t.Context(), wire)
	if err != nil {
		t.Fatal(err)
	}
	bound, err := verified.Bindings()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := native.signing.VerifyCompact(t.Context(), wire); err == nil {
		t.Fatal("authorization context became an ID token")
	}
	if _, err := native.signing.VerifySessionAccessJWT(t.Context(), wire); err == nil {
		t.Fatal("authorization context became private session access")
	}
	payload, err := base64.RawURLEncoding.DecodeString(strings.Split(wire, ".")[1])
	if err != nil {
		t.Fatal(err)
	}
	idToken, _, err := native.signing.SignCompact(t.Context(), payload, now.Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	idWire, err := idToken.Reveal()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := native.signing.VerifyAuthorizationContext(t.Context(), idWire); err == nil {
		t.Fatal("ID-token purpose admitted OAuth continuation")
	}
	for name, change := range map[string]func(*oauth.AuthorizationRequest){
		"state":        func(r *oauth.AuthorizationRequest) { r.State += "-other" },
		"redirect":     func(r *oauth.AuthorizationRequest) { r.RedirectURI += "?other=1" },
		"resource":     func(r *oauth.AuthorizationRequest) { r.Resource = "https://other.example" },
		"client":       func(r *oauth.AuthorizationRequest) { r.ClientID += "-other" },
		"PKCE":         func(r *oauth.AuthorizationRequest) { r.CodeChallenge = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE" },
		"scopes":       func(r *oauth.AuthorizationRequest) { r.Scopes = []string{"identity:write"} },
		"nonce":        func(r *oauth.AuthorizationRequest) { r.Nonce = "original-oidc-nonce" },
		"prompt":       func(r *oauth.AuthorizationRequest) { r.Prompt = "consent" },
		"max age zero": func(r *oauth.AuthorizationRequest) { r.MaxAge = new(uint32(0)) },
	} {
		t.Run(name, func(t *testing.T) {
			r := bound.Request
			change(&r)
			issuer, _ := oauth.NewIssuer(bound.Scope.Issuer)
			scope, err := oauth.AuthorizationPreloginScope(issuer, bound.Scope.Environment, bound.Scope.ClientVersion, r)
			if err != nil || scope.RequestDigest == bound.Scope.RequestDigest {
				t.Fatal("complete request fingerprint omitted a typed field", err)
			}
		})
	}
	for _, value := range []any{verified, bound, oauth.AuthorizationPreloginCheckCommand{Context: verified}} {
		if _, err := json.Marshal(value); err == nil {
			t.Fatal("private continuation automatically serialized")
		}
	}
}

func TestAuthorizationPreloginRejectsSignerWhoseConfiguredLifetimeCannotCoverOriginalFlow(t *testing.T) {
	_, core, _, _, _, now := preloginFixture(t)
	authority, err := oauth.NewSigningAuthority(clockFunc(func() time.Time { return *now }), time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil || authority.AddKey("short-lifetime", key) != nil {
		t.Fatal("prepare existing short signer", err)
	}
	keys, err := authority.PublicKeys(t.Context())
	if err != nil || authority.Activate(keys[0].Kid) != nil {
		t.Fatal("publish existing short signer", err)
	}
	lifecycle := &sessionAccessSigningLifecycle{retainedVerificationKey: retainedVerificationKey{key: keys[0]}}
	signing, err := oauth.NewSigningService(authority, lifecycle)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := oauth.NewAuthorizationPreloginService(core, signing); err == nil {
		t.Fatal("selected five-minute flow cannot fit configured signing lifetime")
	}
}

func TestAuthorizationPreloginRequiresExplicitNativeSelectionAtConstruction(t *testing.T) {
	_, core, native, _, _, _ := preloginFixture(t)
	native.disabled = true
	if _, err := oauth.NewAuthorizationPreloginService(core, native.signing); err == nil {
		t.Fatal("legacy native owner without selected profile admitted prelogin composition")
	}
	if native.issued != 0 || native.checked != 0 || native.completed != 0 {
		t.Fatal("startup readiness performed native I/O")
	}
}
