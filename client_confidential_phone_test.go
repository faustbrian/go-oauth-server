package oauthserver_test

import (
	oauth "github.com/faustbrian/go-oauth-server"
	"testing"
	"time"
)

func TestManagedConfidentialPhonePolicyRequiresExactOptIn(t *testing.T) {
	for _, scopes := range [][]string{{"openid", "phone"}, {"openid", "email"}, {"openid", "profile"}} {
		c := coreConfig(t, time.Now())
		c.OIDCScopes, _ = oauth.NewOIDCScopeCatalog(scopes)
		owner, _ := oauth.NewPlatformOwner("platform")
		c.ManagedClients = &oauth.ManagedClientPolicy{Owner: owner, TenantID: "tenant", Redirects: []string{"https://client.example/cb"}, Scopes: c.Scopes, ConfidentialOIDC: true, ConfidentialOIDCScopes: scopes}
		if _, err := c.Validated(); err != nil {
			t.Fatalf("explicit managed claim ceiling rejected: %v", err)
		}
		if scopes[1] == "phone" {
			p := *c.ManagedClients
			p.ConfidentialOIDCUpdates = true
			p.ConfidentialOIDCClaimsUpdates = true
			current := oauth.Client{AuthenticationMethod: "client_secret_basic", Scopes: scopes}
			if p.AllowsMetadataReplacement(current, scopes) || p.AllowsMetadataReplacement(current, []string{"openid"}) {
				t.Fatal("phone creation ceiling implicitly enabled metadata updates")
			}
		}
		c.ManagedClients.ConfidentialOIDC = false
		if _, err := c.Validated(); err == nil {
			t.Fatal("claim ceiling admitted without confidential OIDC")
		}
	}
}
