package oidc

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	oauth "github.com/faustbrian/go-oauth-server"
)

// A struct embedding the OAuth metadata beside the OIDC projection has one
// jwks_uri (the projection's) and round-trips every OIDC member.
func TestDiscoveryEmbeddingKeepsEveryOIDCField(t *testing.T) {
	d := Discovery{
		DiscoveryOauthMetadata: oauth.DiscoveryOauthMetadata{Issuer: "https://issuer.example", TokenEndpoint: "https://issuer.example/oauth2/token", ScopesSupported: []string{"openid"}},
		OIDCDiscoveryProjection: oauth.OIDCDiscoveryProjection{JWKSURI: "https://issuer.example/.well-known/jwks.json", UserInfoEndpoint: "https://issuer.example/oauth2/userinfo",
			EndSessionEndpoint: "https://issuer.example/oauth2/end-session", SubjectTypesSupported: []string{"public"}, IDTokenSigningAlgValuesSupported: []string{"ES256"}, ClaimsSupported: []string{"sub"}},
	}
	wire, err := json.Marshal(d)
	if err != nil || strings.Count(string(wire), `"jwks_uri"`) != 1 {
		t.Fatal("embedded provider document", string(wire), err)
	}
	var back Discovery
	if err := json.Unmarshal(wire, &back); err != nil || !reflect.DeepEqual(back, d) {
		t.Fatal("embedded provider document lost a member", err, back)
	}
}
