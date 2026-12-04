//go:build integration && oauthflow

package oauthpostgres_test

import (
	"slices"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/apikey"
	oauth "github.com/faustbrian/go-oauth-server"
)

func TestNativeModernUserAPIKeyTransportSelection(t *testing.T) {
	t.Run("modern USER source", func(t *testing.T) {
		h := apiKeyExchangeFixture(t)
		if !h.store.ModernUserAPIKeyExchangeEnabled() || !h.service.ModernUserAPIKeyExchangeEnabled() {
			t.Fatal("actual modern USER owner did not select its transport")
		}
		key, err := identity.NewIdempotencyKey([]byte("m33-modern-user-transport-source"))
		if err != nil {
			t.Fatal(err)
		}
		created, err := h.keys.Create(h.f.ctx, apikey.CreateRequest{Authentication: h.manager, IdempotencyKey: key, Name: "m33-transport-source",
			Permissions: []string{"identity:read", "identity:write"}, ExpiresAt: time.Now().UTC().Add(48 * time.Hour).Truncate(time.Microsecond), Network: "192.0.2.10"})
		if err != nil {
			t.Fatal(err)
		}
		source, err := created.Reveal()
		if err != nil {
			t.Fatal(err)
		}
		request := oauth.TokenRequest{GrantType: oauth.TokenExchangeGrant, ClientID: h.client.ID, ClientAuthentication: h.basic,
			SubjectToken: source, SubjectTokenType: oauth.APIKeyTokenType, Resource: h.client.Resource,
			Scopes: []string{"identity:read", "identity:write"}, Network: "192.0.2.10"}
		parent, err := h.service.ExchangeModernUserAPIKeyAccess(h.f.ctx, request)
		request.SubjectToken, source = "", ""
		if err != nil {
			t.Fatal("modern USER transport failed native exchange", err)
		}
		access, err := parent.AccessToken.Reveal()
		if err != nil {
			t.Fatal(err)
		}
		request.SubjectToken, request.SubjectTokenType, request.Scopes = access, oauth.AccessTokenType, []string{"identity:read"}
		child, err := h.service.ExchangeModernUserAPIKeyAccess(h.f.ctx, request)
		if err != nil || child.Outcome != identity.CommitOutcomeCommitted || !slices.Equal(child.Scopes, request.Scopes) || child.ExpiresAt.After(parent.ExpiresAt) || child.IssuedTokenType != oauth.AccessTokenType || child.RefreshToken != (oauth.Token{}) || child.IDToken != (oauth.IDToken{}) {
			t.Fatal("native transport did not retain the narrowed descendant", err)
		}
	})
	t.Run("legacy remains unselected", func(t *testing.T) {
		h := legacyAPIKeyExchangeFixture(t)
		if h.store.ModernUserAPIKeyExchangeEnabled() || h.service.ModernUserAPIKeyExchangeEnabled() {
			t.Fatal("legacy source selected modern USER transport")
		}
	})
	t.Run("organization remains unselected", func(t *testing.T) {
		h := organizationAPIKeyExchangeFixture(t)
		if h.h.store.ModernUserAPIKeyExchangeEnabled() || h.h.service.ModernUserAPIKeyExchangeEnabled() {
			t.Fatal("organization source selected USER transport")
		}
	})
}
