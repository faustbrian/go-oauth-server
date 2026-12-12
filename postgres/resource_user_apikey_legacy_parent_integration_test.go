//go:build integration && oauthflow

package oauthpostgres_test

import (
	"errors"
	"slices"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/apikey"
	oauth "github.com/faustbrian/go-oauth-server"
	oauthpostgres "github.com/faustbrian/go-oauth-server/postgres"
)

type legacyUserAPIKeyParentResourceToken struct {
	wire      string
	expiresAt time.Time
}

func legacyUserAPIKeyParentResourceChain(t *testing.T, h apiKeyNativeExchange, bare string) (parent, child legacyUserAPIKeyParentResourceToken) {
	t.Helper()
	request := oauth.TokenRequest{GrantType: oauth.TokenExchangeGrant, ClientID: h.client.ID, ClientAuthentication: h.basic, SubjectToken: bare, SubjectTokenType: oauth.APIKeyTokenType, Resource: h.client.Resource, Scopes: []string{"identity:read", "identity:write"}, Network: "192.0.2.10"}
	var tokens [2]legacyUserAPIKeyParentResourceToken
	for i := range tokens {
		result, err := h.service.Token(h.f.ctx, request)
		request.SubjectToken = ""
		if err != nil || result.Outcome != identity.CommitOutcomeCommitted {
			t.Fatal("actual imported legacy key parent/child exchange", err)
		}
		tokens[i].wire, err = result.AccessToken.Reveal()
		tokens[i].expiresAt = result.ExpiresAt
		if err != nil || tokens[i].expiresAt.IsZero() {
			t.Fatal("actual legacy exchange did not return expiring access custody", err)
		}
		request.SubjectToken, request.SubjectTokenType = tokens[i].wire, oauth.AccessTokenType
		request.Scopes = []string{"identity:read"}
	}
	return tokens[0], tokens[1]
}

func TestNativeLegacyUserAPIKeyResourceParentRevocationPreservesUnrelatedChainAndCacheCutoff(t *testing.T) {
	h := legacyAPIKeyExchangeFixture(t)
	imported, _, bare := importLegacyExchangeSource(t, h)
	key := imported.Record
	parentAToken, childAToken := legacyUserAPIKeyParentResourceChain(t, h, bare)
	parentBToken, childBToken := legacyUserAPIKeyParentResourceChain(t, h, bare)
	parentA, childA := parentAToken.wire, childAToken.wire
	parentB, childB := parentBToken.wire, childBToken.wire
	bare = ""
	strict, err := oauthpostgres.NewLegacyUserAPIKeyResourceVerifier(h.f.pool, h.f.oauth, h.f.keys, resourcePolicy(h.f, h.client))
	if err != nil {
		t.Fatal(err)
	}
	pool, counter, _ := resourceCacheObservedPool(t, h.f)
	clock := &resourceCacheTestClock{}
	cached, err := oauthpostgres.NewLegacyUserAPIKeyResourceVerifier(pool, h.f.oauth, h.f.keys, cachedResourcePolicy(h.f, h.client, clock))
	if err != nil {
		t.Fatal(err)
	}
	children := []string{childA, childB}
	originals := make([]oauth.UserAPIKeyResourcePrincipal, len(children))
	for i, token := range children {
		before := counter.queries.Load()
		originals[i], err = cached.Verify(h.f.ctx, oauth.ResourceVerifyRequest{AccessToken: token, Scope: "identity:read"})
		principal := originals[i]
		if err != nil || principal.Owner() != key.Owner || principal.APIKeyActor() != key.ID || principal.Lineage().RootID != key.RootID || principal.Lineage().RootVersion != key.RootVersion || principal.Lineage().Depth != 2 || principal.RequireScope("identity:read") != nil || principal.RequireScope("identity:write") == nil {
			t.Fatal("actual legacy child did not warm its exact narrowed USER-key authority", err)
		}
		if counter.queries.Load() <= before {
			t.Fatal("cold legacy child verification did not read native authority")
		}
		if principal.ReadStartedAt().IsZero() || !principal.ValidUntil().After(principal.ReadStartedAt()) || principal.ValidUntil().After(principal.ReadStartedAt().Add(20*time.Second)) {
			t.Fatal("legacy child lacks the original bounded authority deadline")
		}
	}
	for i, token := range []string{parentA, parentB} {
		parent, err := strict.Verify(h.f.ctx, oauth.ResourceVerifyRequest{AccessToken: token, Scope: "identity:read"})
		if err != nil || parent.Lineage().TokenID != originals[i].Lineage().ParentID || originals[i].Lineage().ParentTokenType != oauth.AccessTokenType {
			t.Fatal("warm child did not bind its actual distinct OAuth parent", err)
		}
	}
	if originals[0].Lineage().ParentID == originals[1].Lineage().ParentID || originals[0].Lineage().TokenID == originals[1].Lineage().TokenID {
		t.Fatal("unrelated control did not have an independent OAuth parent and child")
	}
	cutoff := originals[0].ValidUntil()
	if !parentAToken.expiresAt.After(cutoff) || !childAToken.expiresAt.After(cutoff) {
		t.Fatal("legacy parent and child must outlive the original evidence cutoff")
	}
	coldQueries := counter.queries.Load()
	revoked, err := h.service.Revoke(h.f.ctx, oauth.RevokeRequest{ClientID: h.client.ID, ClientAuthentication: h.basic, Token: parentA, Hint: oauth.TokenAccess, Network: "192.0.2.10"})
	if err != nil || revoked.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("actual legacy-derived OAuth parent A revocation", err)
	}
	requireInvalidUserAPIKeyResource(t, strict, h.f.ctx, parentA)
	requireInvalidUserAPIKeyResource(t, strict, h.f.ctx, childA)
	if !time.Now().Before(cutoff) {
		t.Fatal("strict revocation must be observed before the evidence and OAuth expiries")
	}
	assertUnaffected := func() {
		t.Helper()
		current, err := h.keys.Get(h.f.ctx, apikey.GetRequest{Authentication: h.manager, KeyID: key.ID})
		if err != nil || current.Record.Status != apikey.KeyActive || current.Record.ID != key.ID || current.Record.Owner != key.Owner || current.Record.Version != key.Version || current.Record.AuthorityVersion != key.AuthorityVersion || current.Record.RootID != key.RootID || current.Record.RootVersion != key.RootVersion || !current.Record.ExpiresAt.IsZero() || !slices.Equal(current.Record.Grant, key.Grant) {
			t.Fatal("OAuth parent revocation changed the imported active legacy root", err)
		}
		for _, token := range []string{parentB, childB} {
			principal, err := strict.Verify(h.f.ctx, oauth.ResourceVerifyRequest{AccessToken: token, Scope: "identity:read"})
			if err != nil || principal.Owner() != key.Owner || principal.APIKeyActor() != key.ID || principal.RequireScope("identity:read") != nil {
				t.Fatal("revoking parent A withdrew unrelated same-key chain B", err)
			}
		}
	}
	assertUnaffected()

	copies := []oauth.UserAPIKeyResourcePrincipal{originals[0]}
	for range 3 {
		for i, token := range children {
			warm, err := cached.Verify(h.f.ctx, oauth.ResourceVerifyRequest{AccessToken: token, Scope: "identity:read"})
			original := originals[i]
			if err != nil || warm.Owner() != original.Owner() || warm.APIKeyActor() != original.APIKeyActor() || warm.ClientID() != original.ClientID() || warm.TenantID() != original.TenantID() || warm.Lineage() != original.Lineage() || warm.ReadStartedAt() != original.ReadStartedAt() || warm.ValidUntil() != original.ValidUntil() || warm.RequireScope("identity:read") != nil {
				t.Fatal("warm legacy child lost or renewed original authority without invalidation", err)
			}
			if i == 0 {
				copies = append(copies, warm)
			}
		}
	}
	if counter.queries.Load() != coldQueries {
		t.Fatal("warm legacy children performed central authority reads")
	}

	// SI-04/05: only the verifier's test clock moves. No invalidation is
	// delivered; primary key, lineage and OAuth revocation retain real time.
	clock.at(cutoff.Add(-time.Second))
	nearCutoff, err := cached.Verify(h.f.ctx, oauth.ResourceVerifyRequest{AccessToken: childA, Scope: "identity:read"})
	if err != nil || nearCutoff.ReadStartedAt() != originals[0].ReadStartedAt() || nearCutoff.ValidUntil() != cutoff || nearCutoff.RequireScope("identity:read") != nil || counter.queries.Load() != coldQueries {
		t.Fatal("late warm legacy child refreshed its original parent-revocation deadline", err)
	}
	copies = append(copies, nearCutoff)
	clock.at(cutoff)
	for _, copy := range copies {
		if !errors.Is(copy.RequireScope("identity:read"), oauth.ErrInvalidResourceToken) {
			t.Fatal("copied legacy child authority survived its original fixed cutoff")
		}
	}
	requireInvalidUserAPIKeyResource(t, cached, h.f.ctx, childA)
	if counter.queries.Load() <= coldQueries {
		t.Fatal("expired legacy child did not read current OAuth parent revocation")
	}
	assertUnaffected()
}
