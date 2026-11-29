//go:build integration && oauthflow

package oauthpostgres_test

import (
	"context"
	"errors"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/apikey"
	oauth "github.com/faustbrian/go-oauth-server"
	oauthpostgres "github.com/faustbrian/go-oauth-server/postgres"
)

func userAPIKeyResourceTokens(t *testing.T, h apiKeyNativeExchange) (apikey.Record, []string) {
	t.Helper()
	key, source := createAPIKeyExchangeSource(t, h, "m33-user-resource-source")
	if key.Owner.Spec().Kind != apikey.OwnerUser || key.Owner.Spec().UserID != h.user {
		t.Fatal("actual USER key lost its canonical owner")
	}
	request := oauth.TokenRequest{GrantType: oauth.TokenExchangeGrant, ClientID: h.client.ID, ClientAuthentication: h.basic, SubjectToken: source, SubjectTokenType: oauth.APIKeyTokenType, Resource: h.client.Resource, Scopes: []string{"identity:read"}, Network: "192.0.2.10"}
	var tokens []string
	for range 2 {
		result, err := h.service.Token(h.f.ctx, request)
		request.SubjectToken = ""
		if err != nil || result.Outcome != identity.CommitOutcomeCommitted {
			t.Fatal("actual USER-key root/child issuance", err)
		}
		wire, err := result.AccessToken.Reveal()
		if err != nil {
			t.Fatal(err)
		}
		tokens = append(tokens, wire)
		request.SubjectToken, request.SubjectTokenType = wire, oauth.AccessTokenType
	}
	return key, tokens
}

func TestNativeUserAPIKeyResourceIssuedAccess(t *testing.T) {
	h := apiKeyExchangeFixture(t)
	key, tokens := userAPIKeyResourceTokens(t, h)
	policy := resourcePolicy(h.f, h.client)
	if _, err := oauthpostgres.NewLegacyUserAPIKeyResourceVerifier(h.f.pool, h.f.oauth, h.f.keys, policy); !errors.Is(err, oauth.ErrInvalidRequest) {
		t.Fatal("explicit legacy constructor adopted a modern source", err)
	}
	verifier, err := oauthpostgres.NewUserAPIKeyResourceVerifier(h.f.pool, h.f.oauth, h.f.keys, policy)
	if err != nil {
		t.Fatal(err)
	}
	var parentID string
	for i, token := range tokens {
		principal, err := verifier.Verify(h.f.ctx, oauth.ResourceVerifyRequest{AccessToken: token, Scope: "identity:read"})
		if err != nil || principal.Owner() != key.Owner || principal.APIKeyActor() != key.ID || principal.ClientID() != h.client.ID || principal.ClientVersion() != h.client.Version || principal.TenantID() != h.f.tenant || principal.Resource() != h.client.Resource || principal.RequireScope("identity:read") != nil || principal.RequireScope("identity:write") == nil {
			t.Fatal("issued modern USER-key access lost separate owner/key/client/scope authority", err)
		}
		lineage := principal.Lineage()
		if lineage.RootID != key.RootID || lineage.RootVersion != key.RootVersion || lineage.TokenID == "" || lineage.Depth != uint8(i+1) || i == 0 && (lineage.ParentID != string(key.ID) || lineage.ParentVersion != key.RootVersion || lineage.ParentTokenType != oauth.APIKeyTokenType) || i == 1 && (lineage.ParentID != parentID || lineage.ParentVersion != 1 || lineage.ParentTokenType != oauth.AccessTokenType) {
			t.Fatal("native USER-key resource result lost actual root/parent provenance")
		}
		parentID = lineage.TokenID
		var expires time.Time
		if err := h.f.pool.Raw().QueryRow(h.f.ctx, `SELECT expires_at FROM oauth_store.artifacts WHERE artifact_id=$1`, lineage.TokenID).Scan(&expires); err != nil {
			t.Fatal(err)
		}
		if principal.ReadStartedAt().IsZero() || !principal.ValidUntil().After(principal.ReadStartedAt()) || principal.ValidUntil().After(principal.ReadStartedAt().Add(20*time.Second)) || principal.ValidUntil().After(expires) || principal.ValidUntil().After(key.ExpiresAt) {
			t.Fatal("USER-key authority exceeded original evidence or credential expiry")
		}
		if out, err := verifier.Verify(h.f.ctx, oauth.ResourceVerifyRequest{AccessToken: token, Scope: "identity:write"}); !errors.Is(err, oauth.ErrInvalidScope) || out.Owner() != (apikey.Owner{}) {
			t.Fatal("native USER-key verifier recovered scope removed by exchange", err)
		}
	}
	policy.Resource = "https://foreign-resource.example"
	if _, err := oauthpostgres.NewUserAPIKeyResourceVerifier(h.f.pool, h.f.oauth, h.f.keys, policy); !errors.Is(err, oauth.ErrInvalidRequest) {
		t.Fatal("native USER-key constructor retargeted an unregistered audience", err)
	}
	config := h.f.oauth
	config.ConsentManagement = true
	human, err := oauthpostgres.NewResourceVerifier(h.f.pool, config, h.f.keys, resourcePolicy(h.f, h.client))
	if err != nil {
		t.Fatal(err)
	}
	for _, token := range tokens {
		requireInvalidResource(t, human, h.f.ctx, token)
	}
}

func requireInvalidUserAPIKeyResource(t *testing.T, verifier *oauth.UserAPIKeyResourceVerifier, ctx context.Context, token string) {
	t.Helper()
	out, err := verifier.Verify(ctx, oauth.ResourceVerifyRequest{AccessToken: token, Scope: "identity:read"})
	if !errors.Is(err, oauth.ErrInvalidResourceToken) || out.Owner() != (apikey.Owner{}) || out.APIKeyActor() != "" || out.ClientID() != "" || out.RequireScope("identity:read") == nil {
		t.Fatal("withdrawn USER-key resource authority returned a nonzero principal", err)
	}
}

func TestNativeUserAPIKeyResourceWithdrawalAndOriginalCacheDeadline(t *testing.T) {
	for _, withdrawal := range []string{"root", "parent", "owner"} {
		t.Run(withdrawal, func(t *testing.T) {
			h := apiKeyExchangeFixture(t)
			key, tokens := userAPIKeyResourceTokens(t, h)
			strict, err := oauthpostgres.NewUserAPIKeyResourceVerifier(h.f.pool, h.f.oauth, h.f.keys, resourcePolicy(h.f, h.client))
			if err != nil {
				t.Fatal(err)
			}
			pool, counter, _ := resourceCacheObservedPool(t, h.f)
			clock := &resourceCacheTestClock{}
			cached, err := oauthpostgres.NewUserAPIKeyResourceVerifier(pool, h.f.oauth, h.f.keys, cachedResourcePolicy(h.f, h.client, clock))
			if err != nil {
				t.Fatal(err)
			}
			original := make([]oauth.UserAPIKeyResourcePrincipal, len(tokens))
			for i, token := range tokens {
				original[i], err = cached.Verify(h.f.ctx, oauth.ResourceVerifyRequest{AccessToken: token, Scope: "identity:read"})
				if err != nil || original[i].RequireScope("identity:read") != nil {
					t.Fatal("actual USER-key root/child did not warm current authority", err)
				}
			}
			coldQueries := counter.queries.Load()
			if coldQueries < 2 {
				t.Fatal("cold USER-key decisions did not consult actual native authority")
			}
			switch withdrawal {
			case "root":
				id, err := identity.NewIdempotencyKey([]byte("m33-user-resource-revoke"))
				if err != nil {
					t.Fatal(err)
				}
				result, err := h.keys.Revoke(h.f.ctx, apikey.Revocation{Authentication: h.manager, IdempotencyKey: id, KeyID: key.ID, ExpectedVersion: key.Version, Network: "192.0.2.10"})
				if err != nil || result.Outcome != identity.CommitOutcomeCommitted {
					t.Fatal("actual USER-key root revocation", err)
				}
			case "parent":
				result, err := h.service.Revoke(h.f.ctx, oauth.RevokeRequest{ClientID: h.client.ID, ClientAuthentication: h.basic, Token: tokens[0], Hint: oauth.TokenAccess, Network: "192.0.2.10"})
				if err != nil || result.Outcome != identity.CommitOutcomeCommitted {
					t.Fatal("actual USER-key OAuth parent revocation", err)
				}
			case "owner":
				suspendResourceUser(t, h.f, h.user)
			}
			for i, token := range tokens {
				requireInvalidUserAPIKeyResource(t, strict, h.f.ctx, token)
				for range 3 {
					warm, err := cached.Verify(h.f.ctx, oauth.ResourceVerifyRequest{AccessToken: token, Scope: "identity:read"})
					cold := original[i]
					if err != nil || warm.RequireScope("identity:read") != nil || warm.RequireScope("identity:write") == nil || warm.Owner() != cold.Owner() || warm.APIKeyActor() != cold.APIKeyActor() || warm.ClientID() != cold.ClientID() || warm.ClientVersion() != cold.ClientVersion() || warm.TenantID() != cold.TenantID() || warm.Resource() != cold.Resource() || warm.Lineage() != cold.Lineage() || warm.ReadStartedAt() != cold.ReadStartedAt() || warm.ValidUntil() != cold.ValidUntil() {
						t.Fatal("warm USER-key decision changed its exact authority or original cutoff", err)
					}
				}
			}
			if counter.queries.Load() != coldQueries {
				t.Fatal("warm USER-key decisions performed native authority reads")
			}
			deadline := original[0].ValidUntil()
			if original[1].ValidUntil().After(deadline) {
				deadline = original[1].ValidUntil()
			}
			clock.at(deadline)
			for i, token := range tokens {
				if original[i].RequireScope("identity:read") == nil {
					t.Fatal("copied USER-key decision extended the original withdrawal cutoff")
				}
				requireInvalidUserAPIKeyResource(t, cached, h.f.ctx, token)
			}
		})
	}
}

func TestNativeUserAPIKeyResourceExpiredCacheOutageAndCancellation(t *testing.T) {
	h := apiKeyExchangeFixture(t)
	_, tokens := userAPIKeyResourceTokens(t, h)
	pool, counter, closePool := resourceCacheObservedPool(t, h.f)
	clock := &resourceCacheTestClock{}
	verifier, err := oauthpostgres.NewUserAPIKeyResourceVerifier(pool, h.f.oauth, h.f.keys, cachedResourcePolicy(h.f, h.client, clock))
	if err != nil {
		t.Fatal(err)
	}
	request := oauth.ResourceVerifyRequest{AccessToken: tokens[1], Scope: "identity:read"}
	original, err := verifier.Verify(h.f.ctx, request)
	if err != nil || original.RequireScope(request.Scope) != nil {
		t.Fatal("actual USER-key child did not produce current resource authority", err)
	}
	coldQueries := counter.queries.Load()
	closePool()
	warm, err := verifier.Verify(h.f.ctx, request)
	if err != nil || warm.ValidUntil() != original.ValidUntil() || counter.queries.Load() != coldQueries {
		t.Fatal("still-valid USER-key cache required a native lookup or renewed its cutoff", err)
	}
	ctx, cancel := context.WithCancel(h.f.ctx)
	cancel()
	if out, err := verifier.Verify(ctx, request); !errors.Is(err, context.Canceled) || out.Owner() != (apikey.Owner{}) {
		t.Fatal("canceled warm USER-key read disclosed authority", err)
	}
	clock.at(original.ValidUntil())
	if out, err := verifier.Verify(h.f.ctx, request); !errors.Is(err, oauth.ErrUnavailable) || out.Owner() != (apikey.Owner{}) || out.RequireScope(request.Scope) == nil {
		t.Fatal("expired USER-key decision survived actual PostgreSQL outage", err)
	}
}

func TestNativeUserAPIKeyResourceRejectsExpiredActualAccess(t *testing.T) {
	h := apiKeyExchangeFixture(t)
	h.f.oauth.Protocol.AccessTTL = time.Second
	var err error
	h.service, err = oauthpostgres.NewService(h.f.pool, h.f.oauth, h.f.keys)
	if err != nil {
		t.Fatal(err)
	}
	_, tokens := userAPIKeyResourceTokens(t, h)
	verifier, err := oauthpostgres.NewUserAPIKeyResourceVerifier(h.f.pool, h.f.oauth, h.f.keys, resourcePolicy(h.f, h.client))
	if err != nil {
		t.Fatal(err)
	}
	principal, err := verifier.Verify(h.f.ctx, oauth.ResourceVerifyRequest{AccessToken: tokens[1], Scope: "identity:read"})
	if err != nil || principal.RequireScope("identity:read") != nil {
		t.Fatal("short-lived actual USER-key access did not initially authorize", err)
	}
	waitAuthenticationBoundary(t, h.f, principal.ValidUntil())
	if principal.RequireScope("identity:read") == nil {
		t.Fatal("copied USER-key principal ignored actual token expiry")
	}
	for _, token := range tokens {
		requireInvalidUserAPIKeyResource(t, verifier, h.f.ctx, token)
	}
}
