//go:build integration && oauthflow

package oauthpostgres_test

import (
	"errors"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	oauth "github.com/faustbrian/go-oauth-server"
	oauthpostgres "github.com/faustbrian/go-oauth-server/postgres"
)

func TestNativeOrganizationResourceCacheWarmPrimaryOutageAndExpiredRefreshDenial(t *testing.T) {
	f := organizationAPIKeyExchangeFixture(t)
	key, source := createOrganizationExchangeSource(t, f, "m33-organization-cache-outage")
	request := oauth.TokenRequest{GrantType: oauth.TokenExchangeGrant, ClientID: f.h.client.ID, ClientAuthentication: f.h.basic, SubjectToken: source, SubjectTokenType: oauth.APIKeyTokenType, Resource: f.h.client.Resource, Scopes: []string{"identity:read"}, Network: "192.0.2.10"}
	parent, err := f.h.service.Token(f.h.f.ctx, request)
	request.SubjectToken, source = "", ""
	if err != nil || parent.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("actual organization key did not issue access parent", err)
	}
	parentWire, err := parent.AccessToken.Reveal()
	if err != nil {
		t.Fatal(err)
	}
	request.SubjectToken, request.SubjectTokenType = parentWire, oauth.AccessTokenType
	child, err := f.h.service.Token(f.h.f.ctx, request)
	request.SubjectToken = ""
	if err != nil || child.Outcome != identity.CommitOutcomeCommitted || child.ExpiresAt.After(parent.ExpiresAt) {
		t.Fatal("actual organization access parent did not issue bounded child", err)
	}
	childWire, err := child.AccessToken.Reveal()
	if err != nil {
		t.Fatal(err)
	}

	pool, counter, closePool := resourceCacheObservedPool(t, f.h.f)
	clock := &organizationOutageVerifierClock{}
	verification := resourcePolicy(f.h.f, f.h.client)
	verification.Clock = clock
	verification.Cache = oauth.ResourceCachePolicy{Capacity: 4, ClockUncertainty: time.Second, DecisionRaceBudget: time.Second}
	policy := oauth.OrganizationResourceVerificationConfig{Verification: verification, OrganizationID: f.profile.OrganizationID}
	cached, err := oauthpostgres.NewOrganizationResourceVerifier(pool, f.h.f.oauth, f.h.f.keys, f.profile, policy)
	if err != nil {
		t.Fatal(err)
	}
	type cachedToken struct {
		name, token    string
		expires        time.Time
		original, warm oauth.OrganizationResourcePrincipal
	}
	cases := []cachedToken{
		{name: "parent", token: parentWire, expires: parent.ExpiresAt},
		{name: "child", token: childWire, expires: child.ExpiresAt},
	}
	for i := range cases {
		c := &cases[i]
		c.original, err = cached.Verify(f.h.f.ctx, oauth.ResourceVerifyRequest{AccessToken: c.token, Scope: "identity:read"})
		p := c.original
		if err != nil || p.RequireScope("identity:read") != nil || p.RequireScope("identity:write") == nil || p.Owner() != key.Owner || p.APIKeyActor() != key.ID || p.TenantID() != f.h.f.tenant || p.ClientID() != f.h.client.ID || p.ClientVersion() != f.h.client.Version || p.Resource() != f.h.client.Resource {
			t.Fatal(c.name, "did not produce actual scoped organization/key/caller authority", err)
		}
		if p.ReadStartedAt().IsZero() || !p.ValidUntil().After(p.ReadStartedAt()) || p.ValidUntil().After(p.ReadStartedAt().Add(20*time.Second)) || !p.ValidUntil().Before(c.expires) || p.ValidUntil().After(key.ExpiresAt) {
			t.Fatal(c.name, "did not retain a bounded evidence cutoff before nominal bearer expiry")
		}
	}
	parentLineage, childLineage := cases[0].original.Lineage(), cases[1].original.Lineage()
	if parentLineage.RootID != key.RootID || parentLineage.RootVersion != key.RootVersion || parentLineage.ParentID != string(key.ID) || parentLineage.ParentTokenType != oauth.APIKeyTokenType || parentLineage.Depth != 1 || childLineage.RootID != key.RootID || childLineage.RootVersion != key.RootVersion || childLineage.ParentID != parentLineage.TokenID || childLineage.ParentTokenType != oauth.AccessTokenType || childLineage.Depth != 2 {
		t.Fatal("actual organization parent/child lost key-root or access-parent lineage")
	}
	coldQueries := counter.queries.Load()
	if coldQueries < 2 {
		t.Fatal("cold organization parent/child verification did not consult primary authority")
	}
	closePool()

	// Freeze only the verifier after real primary reads. Source evidence,
	// database time and genuine issuance retain their original timestamps.
	slices.SortFunc(cases, func(a, b cachedToken) int {
		return a.original.ValidUntil().Compare(b.original.ValidUntil())
	})
	warmAt := cases[0].original.ValidUntil().Add(-time.Second)
	for _, c := range cases {
		if warmAt.Before(c.original.ReadStartedAt()) {
			t.Fatal("original organization evidence left no near-cutoff warm window")
		}
	}
	clock.at(warmAt)
	for i := range cases {
		c := &cases[i]
		for range 3 {
			c.warm, err = cached.Verify(f.h.f.ctx, oauth.ResourceVerifyRequest{AccessToken: c.token, Scope: "identity:read"})
			warm, original := c.warm, c.original
			if err != nil || warm.RequireScope("identity:read") != nil || warm.RequireScope("identity:write") == nil {
				t.Fatal(c.name, "lost original scoped authority during primary outage", err)
			}
			if warm.Owner() != original.Owner() || warm.APIKeyActor() != original.APIKeyActor() || warm.TenantID() != original.TenantID() || warm.ClientID() != original.ClientID() || warm.ClientVersion() != original.ClientVersion() || warm.Resource() != original.Resource() || warm.Lineage() != original.Lineage() {
				t.Fatal(c.name, "changed typed owner, key, caller or lineage during primary outage")
			}
			if warm.ReadStartedAt() != original.ReadStartedAt() || warm.ValidUntil() != original.ValidUntil() {
				t.Fatal(c.name, "renewed original evidence during primary outage")
			}
		}
	}
	if counter.queries.Load() != coldQueries {
		t.Fatal("warm organization cache queried primary authority during outage")
	}

	for _, c := range cases {
		clock.at(c.original.ValidUntil())
		now := clock.Now()
		if now.Before(c.original.ValidUntil()) || !now.Before(c.expires) {
			t.Fatal(c.name, "did not exercise original evidence cutoff before nominal bearer expiry")
		}
		if c.original.RequireScope("identity:read") == nil || c.warm.RequireScope("identity:read") == nil {
			t.Fatal(c.name, "copied organization authority survived its original cutoff")
		}
		for range 2 {
			p, err := cached.Verify(f.h.f.ctx, oauth.ResourceVerifyRequest{AccessToken: c.token, Scope: "identity:read"})
			if !errors.Is(err, oauth.ErrUnavailable) || p != (oauth.OrganizationResourcePrincipal{}) || p.RequireScope("identity:read") == nil {
				t.Fatal(c.name, "expired refresh outage exposed cached organization authority", err)
			}
		}
	}
}

type organizationOutageVerifierClock struct{ fixed atomic.Pointer[time.Time] }

func (c *organizationOutageVerifierClock) Now() time.Time {
	if fixed := c.fixed.Load(); fixed != nil {
		return *fixed
	}
	return time.Now().UTC()
}

func (c *organizationOutageVerifierClock) at(instant time.Time) { c.fixed.Store(&instant) }
