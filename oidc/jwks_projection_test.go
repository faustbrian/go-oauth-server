package oidc

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	oauth "github.com/faustbrian/go-oauth-server"
)

type publishedKeys struct {
	oauth.SigningLifecycle
	keys []oauth.PublicSigningKey
}

func (p publishedKeys) PublishSigningKeys(context.Context) ([]oauth.PublicSigningKey, error) {
	return append([]oauth.PublicSigningKey(nil), p.keys...), nil
}

// The OIDC child and an OAuth-only JWKS route both serve the root signing
// service's projection, so for the same published keys (an active key and a
// retired key still published for verification) the bytes are identical and
// pinned here.
func TestJWKSProjectionMatchesTheRootByteForByte(t *testing.T) {
	keys := []oauth.PublicSigningKey{
		{Kty: "EC", Crv: "P-256", Use: "sig", Alg: "ES256", Kid: "active", X: "f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU", Y: "x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0"},
		{Kty: "EC", Crv: "P-256", Use: "sig", Alg: "ES256", Kid: "retired", X: "MKBCTNIcKUSDii11ySs3526iDZ8AiTo7Tu6KPAqv7D4", Y: "4Etl6SRW2YiLUrN5vfvVHuhp7x8PxltmWWlbbM4IFyM"},
	}
	authority, err := oauth.NewSigningAuthority(clockFunc(time.Now), time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := oauth.NewSigningService(authority, publishedKeys{keys: keys})
	if err != nil {
		t.Fatal(err)
	}
	issuer, _ := oauth.NewIssuer("https://issuer.example")
	service, err := NewService(Config{Issuer: issuer, JWKSURI: issuer.String() + "/jwks", UserInfoEndpoint: issuer.String() + "/userinfo", SubjectKey: [32]byte{1}, Clock: clockFunc(time.Now), MaximumDuration: time.Second, Signing: signer}, new(oauth.Service))
	if err != nil {
		t.Fatal(err)
	}
	child, err := service.JWKS(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	root, err := signer.JWKS(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	childWire, _ := json.Marshal(child)
	rootWire, _ := json.Marshal(root)
	const golden = `{"keys":[` +
		`{"kty":"EC","crv":"P-256","use":"sig","alg":"ES256","kid":"active","x":"f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU","y":"x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0"},` +
		`{"kty":"EC","crv":"P-256","use":"sig","alg":"ES256","kid":"retired","x":"MKBCTNIcKUSDii11ySs3526iDZ8AiTo7Tu6KPAqv7D4","y":"4Etl6SRW2YiLUrN5vfvVHuhp7x8PxltmWWlbbM4IFyM"}]}`
	if string(childWire) != golden || string(rootWire) != golden {
		t.Fatal("JWKS projections differ from the golden document", string(childWire), string(rootWire))
	}
}
