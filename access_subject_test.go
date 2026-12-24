package oauthserver_test

import (
	"context"
	"testing"

	oauth "github.com/faustbrian/go-oauth-server"
)

type accessSubjectExtension struct{ subjectExtension }

func (accessSubjectExtension) AccessSubject(oauth.OIDCClaimsInput) (string, error) {
	return "projected", nil
}

// Every token grant carries the composed extension's access-subject
// projection, so access, ID token and UserInfo subjects agree; an extension
// without the capability, or none, leaves it nil for the keyed fallback.
func TestTokenCarriesTheOIDCAccessSubject(t *testing.T) {
	for _, grant := range []oauth.GrantType{oauth.AuthorizationCodeGrant, oauth.RefreshTokenGrant} {
		for name, extension := range map[string]oauth.OIDCExtension{"projection": accessSubjectExtension{}, "plain": subjectExtension{}} {
			sessions, _, now, _ := coreSessionFixture(t)
			c := coreConfig(t, now)
			c.OIDCScopes, _ = oauth.NewOIDCScopeCatalog([]string{"openid"})
			client := c.Clients[0]
			client.ID, client.Scopes = "managed.abcdefghijklmnopqrstuw", []string{"openid"}
			c.ManagedClients = &oauth.ManagedClientPolicy{Owner: client.Owner, TenantID: "tenant", Redirects: client.Redirects, Scopes: c.Scopes, PublicClients: true, PublicOIDC: true}
			var command oauth.TokenCommand
			store := managedOIDCTestStore{client: client, token: func(_ context.Context, c oauth.TokenCommand) (oauth.TokenResult, error) {
				command = c
				return oauth.TokenResult{}, oauth.ErrUnavailable
			}}
			core, err := oauth.NewService(c, oauth.Dependencies{Sessions: sessions, Store: store, Clients: store, OIDC: extension})
			if err != nil {
				t.Fatal(err)
			}
			credential, _ := oauth.NewToken()
			wire, _ := credential.Reveal()
			r := oauth.TokenRequest{GrantType: grant, ClientID: client.ID, Network: "192.0.2.1"}
			if grant == oauth.AuthorizationCodeGrant {
				r.Code, r.CodeVerifier, r.RedirectURI = wire, "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", client.Redirects[0]
			} else {
				r.RefreshToken = wire
			}
			_, _ = core.Token(context.Background(), r)
			if name == "projection" {
				if command.AccessSubject == nil {
					t.Fatal("token command lost the access-subject projection", grant)
				}
				if subject, err := command.AccessSubject(oauth.OIDCClaimsInput{}); err != nil || subject != "projected" {
					t.Fatal("access-subject projection not the extension's", subject, err)
				}
			} else if command.AccessSubject != nil {
				t.Fatal("extension without the capability supplied an access subject", grant)
			}
		}
	}
}
