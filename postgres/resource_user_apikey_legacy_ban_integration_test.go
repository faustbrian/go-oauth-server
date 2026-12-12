//go:build integration && oauthflow

package oauthpostgres_test

import (
	"bytes"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/apikey"
	oauth "github.com/faustbrian/go-oauth-server"
	oauthpostgres "github.com/faustbrian/go-oauth-server/postgres"
)

func TestNativeLegacyUserAPIKeyResourcePublicBanWithUndeliveredInvalidationPreservesOriginalCutoff(t *testing.T) {
	h := legacyAPIKeyExchangeFixture(t)
	imported, _, bare := importLegacyExchangeSource(t, h)
	key := imported.Record
	parent, child := legacyUserAPIKeyParentResourceChain(t, h, bare)
	current, err := h.keys.Get(h.f.ctx, apikey.GetRequest{Authentication: h.manager, KeyID: key.ID})
	if err != nil || current.Record.Status != apikey.KeyActive || current.Record.ID != key.ID || current.Record.Owner != key.Owner || current.Record.Version != key.Version || !current.Record.ExpiresAt.IsZero() {
		t.Fatal("ban positive control requires the actual active nonexpiring imported USER key", err)
	}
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
	type legacyBanResourceWindow struct {
		token    legacyUserAPIKeyParentResourceToken
		original oauth.UserAPIKeyResourcePrincipal
		copies   []oauth.UserAPIKeyResourcePrincipal
	}
	windows := []legacyBanResourceWindow{{token: parent}, {token: child}}
	for i := range windows {
		window := &windows[i]
		strictPrincipal, err := strict.Verify(h.f.ctx, oauth.ResourceVerifyRequest{AccessToken: window.token.wire, Scope: "identity:read"})
		if err != nil || strictPrincipal.Owner() != key.Owner || strictPrincipal.RequireScope("identity:read") != nil {
			t.Fatal("strict legacy resource oracle rejected actual live custody before the ban", err)
		}
		before := counter.queries.Load()
		window.original, err = cached.Verify(h.f.ctx, oauth.ResourceVerifyRequest{AccessToken: window.token.wire, Scope: "identity:read"})
		principal := window.original
		if err != nil || principal.Owner() != key.Owner || principal.Owner().Spec().UserID != h.user || principal.APIKeyActor() != key.ID || principal.RequireScope("identity:read") != nil || principal.ReadStartedAt().IsZero() || !principal.ValidUntil().After(principal.ReadStartedAt()) || principal.ValidUntil().After(principal.ReadStartedAt().Add(20*time.Second)) {
			t.Fatal("genuine legacy parent/child did not warm original bounded owner authority", err)
		}
		if counter.queries.Load() <= before {
			t.Fatal("cold legacy resource verification did not read native authority")
		}
		window.copies = append(window.copies, principal)
		active, err := h.service.Introspect(h.f.ctx, oauth.IntrospectRequest{ClientID: h.client.ID, ClientAuthentication: h.basic, Token: window.token.wire})
		if err != nil || !active.Active || active.Subject != string(h.user) || !active.ExpiresAt.Equal(window.token.expiresAt) {
			t.Fatal("actual live legacy access custody was not active before the public ban", err)
		}
	}
	if windows[0].original.Lineage().Depth != 1 || windows[1].original.Lineage().Depth != 2 || windows[1].original.Lineage().ParentID != windows[0].original.Lineage().TokenID {
		t.Fatal("ban fixture did not bind the actual legacy parent and its child")
	}
	coldQueries := counter.queries.Load()
	readKeyMetadata := func() []byte {
		t.Helper()
		var record []byte
		if err := h.f.pool.Raw().QueryRow(h.f.ctx, `SELECT record FROM identity_api_keys.keys WHERE tenant_id=$1 AND configuration_id=$2 AND key_id=$3`, string(h.f.tenant), key.ConfigurationID, string(key.ID)).Scan(&record); err != nil {
			t.Fatal("stored imported-key metadata unavailable", err)
		}
		return record
	}
	keyBeforeBan := readKeyMetadata()
	assertStoredCredentialsUnrevoked := func() {
		t.Helper()
		if !bytes.Equal(readKeyMetadata(), keyBeforeBan) {
			t.Fatal("owner ban or denied access changed the active imported-key metadata")
		}
		for _, window := range windows {
			var state string
			var expires time.Time
			if err := h.f.pool.Raw().QueryRow(h.f.ctx, `SELECT state,expires_at FROM oauth_store.artifacts WHERE artifact_id=$1`, window.original.Lineage().TokenID).Scan(&state, &expires); err != nil || state != "active" || !expires.Equal(window.token.expiresAt) {
				t.Fatal("owner-ban fixture explicitly revoked or changed an OAuth artifact", err)
			}
		}
	}
	assertStoredCredentialsUnrevoked()

	service, domain := resourceUserBanService(t, h.f, h.user)
	statusQuery := identity.UserStatusQuery{TenantID: h.f.tenant, UserID: h.user}
	active, err := domain.GetStatus(h.f.ctx, statusQuery)
	if err != nil || active.User.Status != identity.StatusActive {
		t.Fatal("public ban requires the actual active native owner", err)
	}
	command, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	ban := identity.UserStatusRequest{CommandID: command, TenantID: h.f.tenant, UserID: h.user, ExpectedVersion: active.User.Version, ExpectedAuthorityVersion: active.AuthorityVersion, CorrelationID: string(command), Reason: "security", ExpiresAt: time.Now().UTC().Truncate(time.Microsecond).Add(30 * time.Minute), ActorScope: authorization.DecisionContext{PolicyRevision: 9, Request: authorization.Request{Tenant: authorization.TenantID(h.f.tenant), Subject: authorization.Subject{Kind: authorization.SubjectServiceAccount, ID: baselineActor}, Action: "identity.admin.user-ban", Resource: authorization.Resource{Type: "identity.user", ID: authorization.ResourceID(h.user)}}}}
	banStartedAt := time.Now().UTC()
	result, err := service.AdminUserBan(h.f.ctx, ban)
	if err != nil || result.CommitOutcome != identity.CommitOutcomeCommitted || result.User.Status != identity.StatusBanned || result.Revocation.Status != identity.RevocationPending || result.Revocation.AuthorityVersion != active.AuthorityVersion+1 {
		t.Fatal("public owner ban did not commit while lifecycle revocation remained pending", err)
	}
	banned, err := domain.GetStatus(h.f.ctx, statusQuery)
	if err != nil || banned.User.Status != identity.StatusBanned || banned.User.Version != active.User.Version+1 || banned.AuthorityVersion != active.AuthorityVersion+1 {
		t.Fatal("public ban did not advance the actual owner authority", err)
	}
	assertStoredCredentialsUnrevoked()
	for _, window := range windows {
		requireInvalidUserAPIKeyResource(t, strict, h.f.ctx, window.token.wire)
		inactive, err := h.service.Introspect(h.f.ctx, oauth.IntrospectRequest{ClientID: h.client.ID, ClientAuthentication: h.basic, Token: window.token.wire})
		if err != nil || inactive.Active || inactive.Subject != "" || inactive.ClientID != "" || inactive.Resource != "" || inactive.Scopes != nil || !inactive.ExpiresAt.IsZero() || inactive.Issuer.String() != "" {
			t.Fatal("banned legacy owner retained introspection authority or metadata", err)
		}
		if !time.Now().Before(window.original.ValidUntil()) {
			t.Fatal("strict owner withdrawal must be observed before original evidence expiry")
		}
	}
	issued, err := h.service.Token(h.f.ctx, oauth.TokenRequest{GrantType: oauth.TokenExchangeGrant, ClientID: h.client.ID, ClientAuthentication: h.basic, SubjectToken: bare, SubjectTokenType: oauth.APIKeyTokenType, Resource: h.client.Resource, Scopes: []string{"identity:read"}, Network: "192.0.2.10"})
	bare = ""
	if !errors.Is(err, oauth.ErrInvalidGrant) || issued.Outcome == identity.CommitOutcomeCommitted || issued.AccessToken != (oauth.Token{}) || issued.RefreshToken != (oauth.Token{}) || issued.IDToken != (oauth.IDToken{}) {
		t.Fatal("unchanged raw legacy key minted fresh authority for its banned owner", err)
	}
	assertStoredCredentialsUnrevoked()

	earliestCutoff := windows[0].original.ValidUntil()
	if windows[1].original.ValidUntil().Before(earliestCutoff) {
		earliestCutoff = windows[1].original.ValidUntil()
	}
	if !time.Now().Before(earliestCutoff) {
		t.Fatal("strict ban and unchanged-key denial must precede original evidence expiry")
	}
	// Reuse occurs late in the original window, not at a freshly reset clock.
	clock.at(earliestCutoff.Add(-time.Second))
	for i := range windows {
		window := &windows[i]
		if window.original.ValidUntil().After(banStartedAt.Add(30 * time.Second)) {
			t.Fatal("original legacy evidence exceeds 30 seconds from the actual public ban")
		}
		for range 3 {
			warm, err := cached.Verify(h.f.ctx, oauth.ResourceVerifyRequest{AccessToken: window.token.wire, Scope: "identity:read"})
			original := window.original
			if err != nil || warm.Owner() != original.Owner() || warm.APIKeyActor() != original.APIKeyActor() || warm.Lineage() != original.Lineage() || warm.ReadStartedAt() != original.ReadStartedAt() || warm.ValidUntil() != original.ValidUntil() || warm.RequireScope("identity:read") != nil {
				t.Fatal("undelivered ban invalidation renewed or discarded original warm authority", err)
			}
			window.copies = append(window.copies, warm)
		}
	}
	if counter.queries.Load() != coldQueries {
		t.Fatal("warm legacy ban decisions performed native authority reads")
	}

	// SI-05: advance only the test verifier clock, not the native ban, key,
	// introspection or minting clocks. Each copy keeps its own original cutoff.
	slices.SortFunc(windows, func(a, b legacyBanResourceWindow) int {
		return a.original.ValidUntil().Compare(b.original.ValidUntil())
	})
	for _, window := range windows {
		cutoff := window.original.ValidUntil()
		if !parent.expiresAt.After(cutoff) || !child.expiresAt.After(cutoff) {
			t.Fatal("both genuine bearer lifetimes must outlive the ban-evidence cutoff")
		}
		clock.at(cutoff)
		for _, copy := range window.copies {
			if !errors.Is(copy.RequireScope("identity:read"), oauth.ErrInvalidResourceToken) {
				t.Fatal("copied legacy ban evidence survived its original cutoff")
			}
		}
		requireInvalidUserAPIKeyResource(t, cached, h.f.ctx, window.token.wire)
		if !clock.Now().Before(parent.expiresAt) || !clock.Now().Before(child.expiresAt) {
			t.Fatal("legacy ban denial was confounded by normal bearer expiry")
		}
	}
	if counter.queries.Load() <= coldQueries {
		t.Fatal("expired legacy ban evidence did not read current banned owner authority")
	}
	assertStoredCredentialsUnrevoked()
}
