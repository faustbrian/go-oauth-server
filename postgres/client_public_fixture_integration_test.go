//go:build integration && oauthflow

package oauthpostgres_test

import (
	"reflect"
	"slices"
	"strings"
	"testing"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/identitytest"
	oauth "github.com/faustbrian/go-oauth-server"
	oauthpostgres "github.com/faustbrian/go-oauth-server/postgres"
)

func TestNativePublicClientConsumesIdentitytestFixtureMetadata(t *testing.T) {
	f := passwordFixture(t)
	enableClientManagement(t, &f)
	data, err := identitytest.NewPublicClientFixtureData(t, identitytest.PublicClientFixtureOptions{
		OwnerID: f.oauth.Protocol.ManagedClients.Owner.PlatformID(),
	})
	if err != nil {
		t.Fatal("synthetic public-client metadata rejected", err)
	}
	f.oauth.Protocol.Resource = data.Client.Resource
	f.oauth.Protocol.Clients = []oauth.Client{data.Client}
	f.oauth.Protocol.ManagedClients.Redirects = slices.Clone(data.Client.Redirects)
	installPublicClients(t, &f)
	service, err := oauthpostgres.NewService(f.pool, f.oauth, f.keys)
	if err != nil {
		t.Fatal("native public-client fixture configuration rejected", err)
	}
	request := clientCreateRequest(t, f, data.Client.ID)
	request.Owner = data.Client.Owner
	request.Public = data.Client.Public
	request.Redirects = slices.Clone(data.Client.Redirects)
	request.Scopes = slices.Clone(data.Client.Scopes)
	created, err := service.ClientCreate(f.ctx, request)
	if err != nil {
		t.Fatal("fixture metadata registration failed", err)
	}
	if created.Completion.Outcome != identity.CommitOutcomeCommitted || created.Client.ID == data.Client.ID || !strings.HasPrefix(created.Client.ID, oauth.ManagedClientPrefix) {
		t.Fatal("native registration did not own the committed client identity")
	}
	if _, err := created.Secret.Reveal(); err == nil {
		t.Fatal("public metadata registration returned a secret")
	}
	fresh, err := oauthpostgres.NewService(f.pool, f.oauth, f.keys)
	if err != nil {
		t.Fatal("fresh native service rejected fixture configuration", err)
	}
	read, err := fresh.ClientGet(f.ctx, oauth.ClientReadRequest{
		Owner: data.Client.Owner, TenantID: f.tenant, Session: f.browser, ClientID: created.Client.ID,
	})
	if err != nil {
		t.Fatal("fresh native service could not read registered fixture metadata", err)
	}
	client := read.Client
	want := data.Client
	want.ID = created.Client.ID
	if !reflect.DeepEqual(client, want) {
		t.Fatal("registered native public-client metadata differs from fixture")
	}
}
