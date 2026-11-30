//go:build integration && oauthflow

package oauthpostgres_test

import (
	"errors"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/apikey"
	oauth "github.com/faustbrian/go-oauth-server"
	oauthpostgres "github.com/faustbrian/go-oauth-server/postgres"
)

func TestNativeUserAPIKeyResourceMultiInstanceLostInvalidation(t *testing.T) {
	h := apiKeyExchangeFixture(t)
	key, tokens := userAPIKeyResourceTokens(t, h)
	if len(tokens) != 2 || key.Owner.Spec().Kind != apikey.OwnerUser || key.Owner.Spec().UserID != h.user {
		t.Fatal("multi-instance qualification requires an actual USER key and its access parent/child")
	}

	type consumer struct {
		name      string
		verifier  *oauth.UserAPIKeyResourceVerifier
		clock     *resourceCacheTestClock
		counter   *resourceCacheSQLCounter
		closePool func()
		original  []oauth.UserAPIKeyResourcePrincipal
		queries   int64
	}
	consumers := make([]consumer, 0, 2)
	expires := make([]time.Time, len(tokens))
	for _, name := range []string{"refresh-outage", "confirmed-revocation"} {
		pool, counter, closePool := resourceCacheObservedPool(t, h.f)
		clock := &resourceCacheTestClock{}
		verifier, err := oauthpostgres.NewUserAPIKeyResourceVerifier(pool, h.f.oauth, h.f.keys, cachedResourcePolicy(h.f, h.client, clock))
		if err != nil {
			t.Fatal(name, "independent native verifier construction", err)
		}
		instance := consumer{name: name, verifier: verifier, clock: clock, counter: counter, closePool: closePool, original: make([]oauth.UserAPIKeyResourcePrincipal, len(tokens))}
		for i, token := range tokens {
			before := counter.queries.Load()
			principal, err := verifier.Verify(h.f.ctx, oauth.ResourceVerifyRequest{AccessToken: token, Scope: "identity:read"})
			if err != nil || principal.RequireScope("identity:read") != nil || principal.RequireScope("identity:write") == nil {
				t.Fatal(name, "actual narrowed access did not produce scope-bound authority", err)
			}
			if counter.queries.Load() <= before {
				t.Fatal(name, "cold consumer reused another instance's authority instead of reading PostgreSQL")
			}
			if principal.Owner() != key.Owner || principal.APIKeyActor() != key.ID || principal.TenantID() != h.f.tenant ||
				principal.ClientID() != h.client.ID || principal.ClientVersion() != h.client.Version || principal.Resource() != h.client.Resource {
				t.Fatal(name, "cold authority confused the USER owner, key actor, client or audience")
			}
			lineage := principal.Lineage()
			if lineage.RootID != key.RootID || lineage.RootVersion != key.RootVersion || lineage.TokenID == "" || lineage.Depth != uint8(i+1) {
				t.Fatal(name, "cold authority lost its actual key root or exchange depth")
			}
			if i == 0 {
				if lineage.ParentID != string(key.ID) || lineage.ParentVersion != key.RootVersion || lineage.ParentTokenType != oauth.APIKeyTokenType {
					t.Fatal(name, "first access did not retain its actual USER-key parent")
				}
			} else if lineage.ParentID != instance.original[0].Lineage().TokenID || lineage.ParentVersion != 1 ||
				lineage.ParentTokenType != oauth.AccessTokenType || lineage.TokenID == lineage.ParentID {
				t.Fatal(name, "exchange child did not retain its actual access parent")
			}
			if len(consumers) == 0 {
				if err := h.f.pool.Raw().QueryRow(h.f.ctx, `SELECT expires_at FROM oauth_store.artifacts WHERE artifact_id=$1`, lineage.TokenID).Scan(&expires[i]); err != nil {
					t.Fatal(err)
				}
			} else if lineage != consumers[0].original[i].Lineage() {
				t.Fatal(name, "independent consumers observed different root/parent/token authority")
			}
			if principal.ReadStartedAt().IsZero() || !principal.ValidUntil().After(principal.ReadStartedAt()) ||
				principal.ValidUntil().After(principal.ReadStartedAt().Add(20*time.Second)) || principal.ValidUntil().After(expires[i]) || principal.ValidUntil().After(key.ExpiresAt) {
				t.Fatal(name, "cold authority exceeded its original native window or actual token/key expiry")
			}
			instance.original[i] = principal
		}
		instance.queries = counter.queries.Load()
		consumers = append(consumers, instance)
	}
	if expires[1].After(expires[0]) {
		t.Fatal("actual exchange child outlived its access parent")
	}

	idempotency, err := identity.NewIdempotencyKey([]byte("m33-user-multi-instance-root-revoke"))
	if err != nil {
		t.Fatal(err)
	}
	revoked, err := h.keys.Revoke(h.f.ctx, apikey.Revocation{Authentication: h.manager, IdempotencyKey: idempotency, KeyID: key.ID, ExpectedVersion: key.Version, Network: "192.0.2.10"})
	if err != nil || revoked.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("actual native USER-key root revocation", err)
	}
	consumers[0].closePool()

	requireWarm := func(instance consumer, i int) {
		t.Helper()
		warm, err := instance.verifier.Verify(h.f.ctx, oauth.ResourceVerifyRequest{AccessToken: tokens[i], Scope: "identity:read"})
		cold := instance.original[i]
		if err != nil || warm.RequireScope("identity:read") != nil || warm.RequireScope("identity:write") == nil {
			t.Fatal(instance.name, "warm consumer lost narrowed authority before its own cutoff", err)
		}
		if warm.Owner() != cold.Owner() || warm.APIKeyActor() != cold.APIKeyActor() || warm.TenantID() != cold.TenantID() ||
			warm.ClientID() != cold.ClientID() || warm.ClientVersion() != cold.ClientVersion() || warm.Resource() != cold.Resource() || warm.Lineage() != cold.Lineage() {
			t.Fatal(instance.name, "warm consumer changed exact owner/key/client/scope lineage")
		}
		if warm.ReadStartedAt() != cold.ReadStartedAt() || warm.ValidUntil() != cold.ValidUntil() {
			t.Fatal(instance.name, "warm hits renewed the original authority evidence")
		}
		if instance.counter.queries.Load() != instance.queries {
			t.Fatal(instance.name, "warm consumer refreshed native authority without expiration")
		}
	}
	for _, instance := range consumers {
		latestStart := instance.original[0].ReadStartedAt()
		earliestCutoff := instance.original[0].ValidUntil()
		for _, original := range instance.original[1:] {
			if original.ReadStartedAt().After(latestStart) {
				latestStart = original.ReadStartedAt()
			}
			if original.ValidUntil().Before(earliestCutoff) {
				earliestCutoff = original.ValidUntil()
			}
		}
		if !earliestCutoff.After(latestStart) {
			t.Fatal(instance.name, "actual parent/child observations have no shared warm window")
		}
		instance.clock.at(latestStart.Add(earliestCutoff.Sub(latestStart) / 2))
		for i := range tokens {
			for range 3 {
				requireWarm(instance, i)
			}
		}
	}

	for index, instance := range consumers {
		order := []int{0, 1}
		if instance.original[1].ValidUntil().Before(instance.original[0].ValidUntil()) {
			order[0], order[1] = 1, 0
		}
		for _, i := range order {
			instance.clock.at(instance.original[i].ValidUntil())
			if err := instance.original[i].RequireScope("identity:read"); !errors.Is(err, oauth.ErrInvalidResourceToken) {
				t.Fatal(instance.name, "copied principal survived its own original cutoff", err)
			}
			beforeRefresh := instance.counter.queries.Load()
			out, err := instance.verifier.Verify(h.f.ctx, oauth.ResourceVerifyRequest{AccessToken: tokens[i], Scope: "identity:read"})
			expected := oauth.ErrInvalidResourceToken
			if index == 0 {
				expected = oauth.ErrUnavailable
			}
			if !errors.Is(err, expected) || out != (oauth.UserAPIKeyResourcePrincipal{}) || out.RequireScope("identity:read") == nil {
				t.Fatal(instance.name, "expired consumer retained authority after failed refresh", err)
			}
			if index == 1 && instance.counter.queries.Load() <= beforeRefresh {
				t.Fatal(instance.name, "expired consumer did not confirm actual native root revocation")
			}
		}
		if index == 0 {
			for i := range tokens {
				requireWarm(consumers[1], i)
			}
		}
	}
}
