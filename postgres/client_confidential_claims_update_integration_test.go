//go:build integration && oauthflow

package oauthpostgres_test

import (
	"slices"
	"testing"

	identity "github.com/faustbrian/go-identity"
	oauth "github.com/faustbrian/go-oauth-server"
	"golang.org/x/oauth2"
)

func TestNativeConfidentialClaimsUpdateOriginalBasicAndFreshConsent(t *testing.T) {
	f := passwordFixture(t)
	signer, subjectKey := managedConfidentialOIDCFixture(t, &f, true)
	f.oauth.Protocol.OIDCScopes, _ = oauth.NewOIDCScopeCatalog([]string{"openid", "email"})
	p := f.oauth.Protocol.ManagedClients
	p.ConfidentialOIDC, p.ConfidentialOIDCUpdates, p.ConfidentialOIDCClaimsUpdates = true, true, true
	p.ConfidentialOIDCScopes = []string{"openid", "email"}
	p.Redirects = []string{"https://managed.example/callback", "https://managed.example/new"}
	core, child, _ := managedConfidentialEmailServices(t, f, signer, subjectKey)
	create := clientCreateRequest(t, f, "claims-update-create")
	create.Scopes = []string{"openid", "email"}
	created, err := core.ClientCreate(f.ctx, create)
	if err != nil {
		t.Fatal("create genuine confidential email registration", err)
	}
	secret, err := created.Secret.Reveal()
	if err != nil {
		t.Fatal("initial Basic custody", err)
	}
	consumer := newManagedClaimsRP(t, f, core, child, created.Client)
	consumer.client.ClientSecret, consumer.client.Endpoint.AuthStyle = secret, oauth2.AuthStyleInHeader
	oldToken, originalID := consumer.issue(t, create.Scopes, "before-claims-update")
	x := confidentialUpdateFixture{f: f, client: created.Client}
	before := readConfidentialUpdateState(t, x)
	request := clientUpdateRequest(t, f, created.Client, "claims-update-original")
	request.Scopes = []string{"openid"}
	// An existing update selection alone must not permit a claims registration.
	p.ConfidentialOIDCClaimsUpdates = false
	unselected, _, _ := managedConfidentialEmailServices(t, f, signer, subjectKey)
	if out, err := unselected.ClientUpdate(f.ctx, request); err == nil || out.Client.ID != "" {
		t.Fatal("unselected claims update accepted")
	}
	requireConfidentialUpdateState(t, x, before, "1", 0)
	p.ConfidentialOIDCClaimsUpdates = true
	updated, err := core.ClientUpdate(f.ctx, request)
	if err != nil || updated.Completion.Outcome != identity.CommitOutcomeCommitted || updated.Client.Version != 2 || updated.Client.Public || updated.Client.AuthenticationMethod != "client_secret_basic" || !slices.Equal(updated.Client.Scopes, []string{"openid"}) {
		t.Fatal("selected confidential claim narrowing", err)
	}
	requireConfidentialUpdateState(t, x, before, "2", 1)
	if info, err := child.UserInfo(f.ctx, oauth.UserInfoRequest{ClientID: created.Client.ID, AccessToken: oldToken.AccessToken}); err == nil || info.Subject != "" {
		t.Fatal("pre-update access retained old consent")
	}
	basic := confidentialBasic(t, created.Client.ID, secret)
	if out, err := core.Token(f.ctx, oauth.TokenRequest{GrantType: oauth.RefreshTokenGrant, ClientID: created.Client.ID, ClientAuthentication: basic, RefreshToken: oldToken.RefreshToken, Network: "192.0.2.1"}); err == nil || out.AccessToken != (oauth.Token{}) {
		t.Fatal("pre-update refresh retained authority")
	}
	fresh := newManagedClaimsRP(t, f, core, child, updated.Client)
	fresh.client.ClientSecret, fresh.client.Endpoint.AuthStyle = secret, oauth2.AuthStyleInHeader
	token, id := fresh.issue(t, []string{"openid"}, "after-claims-update")
	if id.Subject != originalID.Subject {
		t.Fatal("metadata update changed original subject")
	}
	fresh.userInfo(t, token, id.Subject, []string{"openid"}, "", "", "")
	retry, err := core.ClientUpdate(f.ctx, request)
	if err != nil || !retry.Completion.Replayed || retry.Completion.CommandID != updated.Completion.CommandID || retry.Client.Version != 2 {
		t.Fatal("original metadata-only replay", err)
	}
	requireConfidentialUpdateState(t, x, before, "2", 1)
}
