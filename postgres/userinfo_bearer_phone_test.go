package oauthpostgres

import (
	oauth "github.com/faustbrian/go-oauth-server"
	"testing"
)

func TestPhoneBearerScopeCeiling(t *testing.T) {
	for _, scopes := range [][]string{{"openid"}, {"email", "openid"}, {"openid", "profile"}, {"openid", "phone", "profile"}} {
		if bearerUserInfoPhone.matchesClaimScopes(scopes) {
			t.Fatal("phone profile admitted a different claim ceiling")
		}
	}
	if !bearerUserInfoPhone.matchesClaimScopes([]string{"openid", "phone"}) {
		t.Fatal("phone profile denied its exact claim ceiling")
	}
}

func TestPhoneBearerGrantRequiresSelectedBasicClient(t *testing.T) {
	owner, err := oauth.NewPlatformOwner("platform")
	if err != nil {
		t.Fatal(err)
	}
	scopes := []string{"openid", "phone"}
	s := Store{bearerUserInfo: bearerUserInfoPhone, config: Config{Protocol: oauth.Config{AccessFormat: oauth.AccessFormatOpaque,
		ManagedClients: &oauth.ManagedClientPolicy{Owner: owner, ConfidentialOIDC: true, ConfidentialOIDCScopes: scopes},
	}}}
	client := oauth.Client{ID: "managed-client", AuthenticationMethod: "client_secret_basic", Scopes: scopes}
	// Managed identifiers use the owner's namespace, not arbitrary client IDs.
	client.ID = oauth.ManagedClientPrefix + "abcdefghijklmnopqrstuw"
	if !s.bearerUserInfoGrant(client, scopes) || !s.bearerUserInfoGrant(client, []string{"openid"}) {
		t.Fatal("selected phone or narrowed openid grant denied")
	}
	client.Public = true
	if s.bearerUserInfoGrant(client, scopes) {
		t.Fatal("public client admitted by Basic profile")
	}
}
