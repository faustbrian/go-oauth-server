package oidc

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	oauth "github.com/faustbrian/go-oauth-server"
)

// The provider document merges the OAuth and OIDC parts with one jwks_uri and
// reads back into both parts.
func TestDiscoveryJSONMergesPartsWithOneJWKSURI(t *testing.T) {
	d := Discovery{
		DiscoveryOauthMetadata:  oauth.DiscoveryOauthMetadata{Issuer: "https://issuer.example", TokenEndpoint: "https://issuer.example/oauth2/token", JWKSURI: "https://issuer.example/.well-known/jwks.json", ScopesSupported: []string{"openid"}},
		OIDCDiscoveryProjection: oauth.OIDCDiscoveryProjection{JWKSURI: "https://issuer.example/.well-known/jwks.json", UserInfoEndpoint: "https://issuer.example/oauth2/userinfo"},
	}
	wire, err := json.Marshal(d)
	if err != nil || strings.Count(string(wire), `"jwks_uri"`) != 1 || !strings.Contains(string(wire), `"userinfo_endpoint":"https://issuer.example/oauth2/userinfo"`) || !strings.Contains(string(wire), `"token_endpoint":"https://issuer.example/oauth2/token"`) {
		t.Fatal("merged provider document", string(wire), err)
	}
	var back Discovery
	if err := json.Unmarshal(wire, &back); err != nil || !reflect.DeepEqual(back.OIDCDiscoveryProjection, d.OIDCDiscoveryProjection) || back.DiscoveryOauthMetadata.Issuer != d.Issuer || back.DiscoveryOauthMetadata.JWKSURI != d.OIDCDiscoveryProjection.JWKSURI {
		t.Fatal("provider document did not read back", err)
	}
}
