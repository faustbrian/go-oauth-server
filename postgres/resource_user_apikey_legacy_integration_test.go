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

func legacyUserAPIKeyResourceTokens(t *testing.T, h apiKeyNativeExchange) (apikey.Record, []string) {
	t.Helper()
	imported, _, bare := importLegacyExchangeSource(t, h)
	key := imported.Record
	if !key.ExpiresAt.IsZero() || key.Owner.Spec().Kind != apikey.OwnerUser || key.Owner.Spec().UserID != h.user {
		t.Fatal("digest-only legacy import changed original expiry or canonical USER owner")
	}
	request := oauth.TokenRequest{GrantType: oauth.TokenExchangeGrant, ClientID: h.client.ID, ClientAuthentication: h.basic, SubjectToken: bare, SubjectTokenType: oauth.APIKeyTokenType, Resource: h.client.Resource, Scopes: []string{"identity:read", "identity:write"}, Network: "192.0.2.10"}
	var tokens []string
	for range 2 {
		result, err := h.service.Token(h.f.ctx, request)
		request.SubjectToken = ""
		if err != nil || result.Outcome != identity.CommitOutcomeCommitted {
			t.Fatal("actual imported legacy key root/child exchange", err)
		}
		wire, err := result.AccessToken.Reveal()
		if err != nil {
			t.Fatal(err)
		}
		tokens = append(tokens, wire)
		request.SubjectToken, request.SubjectTokenType = wire, oauth.AccessTokenType
		request.Scopes = []string{"identity:read"}
	}
	return key, tokens
}

func TestNativeLegacyUserAPIKeyResourceDelegation(t *testing.T) {
	h := legacyAPIKeyExchangeFixture(t)
	key, tokens := legacyUserAPIKeyResourceTokens(t, h)
	policy := resourcePolicy(h.f, h.client)
	if _, err := oauthpostgres.NewUserAPIKeyResourceVerifier(h.f.pool, h.f.oauth, h.f.keys, policy); !errors.Is(err, oauth.ErrInvalidRequest) {
		t.Fatal("modern default constructor adopted a legacy source", err)
	}
	strict, err := oauthpostgres.NewLegacyUserAPIKeyResourceVerifier(h.f.pool, h.f.oauth, h.f.keys, policy)
	if err != nil {
		t.Fatal(err)
	}
	wrongSource := h.f.oauth
	selected := *wrongSource.APIKeyExchange
	modernSpec := selected.Configuration.Spec()
	modernSpec.Algorithm, modernSpec.State, modernSpec.AllowLegacyNoExpiry = apikey.AlgorithmModernHMACSHA256, apikey.ConfigurationActive, false
	selected.Configuration, err = apikey.NewConfiguration(modernSpec)
	if err != nil {
		t.Fatal(err)
	}
	wrongSource.APIKeyExchange = &selected
	if _, err := oauthpostgres.NewLegacyUserAPIKeyResourceVerifier(h.f.pool, wrongSource, h.f.keys, policy); !errors.Is(err, oauth.ErrInvalidRequest) {
		t.Fatal("legacy constructor accepted a mismatched modern verification source", err)
	}
	var parent string
	for i, token := range tokens {
		principal, err := strict.Verify(h.f.ctx, oauth.ResourceVerifyRequest{AccessToken: token, Scope: "identity:read"})
		if err != nil || principal.Owner() != key.Owner || principal.APIKeyActor() != key.ID || principal.ClientID() != h.client.ID || principal.ClientVersion() != h.client.Version || principal.TenantID() != h.f.tenant || principal.Resource() != h.client.Resource || principal.RequireScope("identity:read") != nil || principal.RequireScope("identity:write") == nil {
			t.Fatal("native legacy access lost distinct original owner/key/Basic caller/scope", err)
		}
		lineage := principal.Lineage()
		if lineage.RootID != key.RootID || lineage.RootVersion != key.RootVersion || lineage.TokenID == "" || lineage.Depth != uint8(i+1) || i == 0 && (lineage.ParentID != string(key.ID) || lineage.ParentVersion != key.RootVersion || lineage.ParentTokenType != oauth.APIKeyTokenType) || i == 1 && (lineage.ParentID != parent || lineage.ParentVersion != 1 || lineage.ParentTokenType != oauth.AccessTokenType) {
			t.Fatal("legacy resource principal changed actual root/parent provenance")
		}
		parent = lineage.TokenID
		var expires time.Time
		if err := h.f.pool.Raw().QueryRow(h.f.ctx, `SELECT expires_at FROM oauth_store.artifacts WHERE artifact_id=$1`, lineage.TokenID).Scan(&expires); err != nil {
			t.Fatal(err)
		}
		if principal.ReadStartedAt().IsZero() || !principal.ValidUntil().After(principal.ReadStartedAt()) || principal.ValidUntil().After(principal.ReadStartedAt().Add(20*time.Second)) || principal.ValidUntil().After(expires) {
			t.Fatal("nonexpiring legacy key removed actual token/evidence expiry")
		}
	}
	if out, err := strict.Verify(h.f.ctx, oauth.ResourceVerifyRequest{AccessToken: tokens[1], Scope: "identity:write"}); !errors.Is(err, oauth.ErrInvalidScope) || out.Owner() != (apikey.Owner{}) {
		t.Fatal("legacy child recovered scope removed by actual exchange", err)
	}
	pool, counter, _ := resourceCacheObservedPool(t, h.f)
	clock := &resourceCacheTestClock{}
	cached, err := oauthpostgres.NewLegacyUserAPIKeyResourceVerifier(pool, h.f.oauth, h.f.keys, cachedResourcePolicy(h.f, h.client, clock))
	if err != nil {
		t.Fatal(err)
	}
	request := oauth.ResourceVerifyRequest{AccessToken: tokens[1], Scope: "identity:read"}
	original, err := cached.Verify(h.f.ctx, request)
	if err != nil || original.RequireScope(request.Scope) != nil {
		t.Fatal("actual legacy child could not warm native resource evidence", err)
	}
	coldQueries := counter.queries.Load()
	current, err := h.keys.Get(h.f.ctx, apikey.GetRequest{Authentication: h.manager, KeyID: key.ID})
	if err != nil || current.Record.ID != key.ID || current.Record.Owner != key.Owner || !current.Record.ExpiresAt.IsZero() {
		t.Fatal("resource verification changed imported legacy identity or absent expiry", err)
	}
	id, err := identity.NewIdempotencyKey([]byte("m33-legacy-resource-revoke"))
	if err != nil {
		t.Fatal(err)
	}
	revoked, err := h.keys.Revoke(h.f.ctx, apikey.Revocation{Authentication: h.manager, IdempotencyKey: id, KeyID: key.ID, ExpectedVersion: current.Record.Version, Network: "192.0.2.10"})
	if err != nil || revoked.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("actual imported legacy key revocation", err)
	}
	for _, token := range tokens {
		requireInvalidUserAPIKeyResource(t, strict, h.f.ctx, token)
	}
	for range 3 {
		warm, err := cached.Verify(h.f.ctx, request)
		if err != nil || warm.Owner() != original.Owner() || warm.APIKeyActor() != original.APIKeyActor() || warm.ClientID() != original.ClientID() || warm.TenantID() != original.TenantID() || warm.Lineage() != original.Lineage() || warm.ReadStartedAt() != original.ReadStartedAt() || warm.ValidUntil() != original.ValidUntil() || warm.RequireScope(request.Scope) != nil {
			t.Fatal("legacy warm decision changed authority or original revocation cutoff", err)
		}
	}
	if counter.queries.Load() != coldQueries {
		t.Fatal("warm legacy verifier required central authority lookup")
	}
	clock.at(original.ValidUntil())
	if original.RequireScope(request.Scope) == nil {
		t.Fatal("copied legacy principal survived original revocation cutoff")
	}
	requireInvalidUserAPIKeyResource(t, cached, h.f.ctx, tokens[1])
	current, err = h.keys.Get(h.f.ctx, apikey.GetRequest{Authentication: h.manager, KeyID: key.ID})
	if err != nil || current.Record.ID != key.ID || current.Record.Owner != key.Owner || !current.Record.ExpiresAt.IsZero() || current.Record.Status != apikey.KeyRevoked {
		t.Fatal("resource verification invented legacy expiry or changed imported identity", err)
	}
}

func TestNativeLegacyUserAPIKeyResourceExpiredCacheFailsClosed(t *testing.T) {
	h := legacyAPIKeyExchangeFixture(t)
	_, tokens := legacyUserAPIKeyResourceTokens(t, h)
	pool, counter, closePool := resourceCacheObservedPool(t, h.f)
	clock := &resourceCacheTestClock{}
	verifier, err := oauthpostgres.NewLegacyUserAPIKeyResourceVerifier(pool, h.f.oauth, h.f.keys, cachedResourcePolicy(h.f, h.client, clock))
	if err != nil {
		t.Fatal(err)
	}
	request := oauth.ResourceVerifyRequest{AccessToken: tokens[1], Scope: "identity:read"}
	original, err := verifier.Verify(h.f.ctx, request)
	if err != nil || original.RequireScope(request.Scope) != nil {
		t.Fatal("actual legacy child could not warm current resource authority", err)
	}
	coldQueries := counter.queries.Load()
	closePool()
	warm, err := verifier.Verify(h.f.ctx, request)
	if err != nil || warm.ValidUntil() != original.ValidUntil() || counter.queries.Load() != coldQueries {
		t.Fatal("valid legacy evidence required native lookup or renewed cutoff", err)
	}
	ctx, cancel := context.WithCancel(h.f.ctx)
	cancel()
	if out, err := verifier.Verify(ctx, request); !errors.Is(err, context.Canceled) || out.Owner() != (apikey.Owner{}) {
		t.Fatal("canceled legacy cache read disclosed authority", err)
	}
	clock.at(original.ValidUntil())
	if out, err := verifier.Verify(h.f.ctx, request); !errors.Is(err, oauth.ErrUnavailable) || out.Owner() != (apikey.Owner{}) || out.RequireScope(request.Scope) == nil {
		t.Fatal("expired legacy evidence survived actual PostgreSQL outage", err)
	}
}
