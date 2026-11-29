package oauthserver_test

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/faustbrian/go-identity/apikey"
	oauth "github.com/faustbrian/go-oauth-server"
)

type userAPIKeyResourceReader func(context.Context, string) (oauth.UserAPIKeyResourceAccessProjection, error)

func (f userAPIKeyResourceReader) ReadUserAPIKeyResourceAccess(ctx context.Context, wire string) (oauth.UserAPIKeyResourceAccessProjection, error) {
	return f(ctx, wire)
}

func userAPIKeyResourceProjection(now *time.Time) (oauth.ResourceVerificationConfig, oauth.UserAPIKeyResourceAccessProjection) {
	c, _ := resourceCacheFixture(now)
	owner, _ := apikey.NewOwner(apikey.OwnerSpec{TenantID: c.TenantID, Kind: apikey.OwnerUser, UserID: "user-owner", Version: 2})
	p := oauth.UserAPIKeyResourceAccessProjection{
		Issuer: c.Issuer, Environment: c.Environment, Owner: owner, APIKeyActor: "user-key",
		TenantID: c.TenantID, ClientID: c.ClientID, ClientVersion: c.ClientVersion, Resource: c.Resource,
		Scopes: c.Scopes.Scopes(), Kind: oauth.TokenAccess,
		Lineage:       oauth.UserAPIKeyResourceLineage{RootID: "user-key", RootVersion: 3, ParentID: "parent-access", ParentTokenType: oauth.AccessTokenType, ParentVersion: 1, TokenID: "current-access", Depth: 2},
		ReadStartedAt: *now, ValidUntil: now.Add(18 * time.Second), TokenExpiresAt: now.Add(time.Minute), CredentialExpiresAt: now.Add(time.Hour),
	}
	return c, p
}

func TestUserAPIKeyResourceRetainsSeparateOwnerActorClientAndOriginalScope(t *testing.T) {
	now := time.Now().UTC()
	c, projection := userAPIKeyResourceProjection(&now)
	c.Cache = oauth.ResourceCachePolicy{}
	var failure error
	verifier, err := oauth.NewUserAPIKeyResourceVerifier(c, userAPIKeyResourceReader(func(context.Context, string) (oauth.UserAPIKeyResourceAccessProjection, error) {
		return projection, failure
	}))
	if err != nil {
		t.Fatal(err)
	}
	request := oauth.ResourceVerifyRequest{AccessToken: "borrowed-user-key-access", Scope: "identity:read"}
	principal, err := verifier.Verify(t.Context(), request)
	if err != nil || principal.Owner() != projection.Owner || principal.APIKeyActor() != projection.APIKeyActor || principal.ClientID() != c.ClientID || principal.ClientVersion() != c.ClientVersion || principal.TenantID() != c.TenantID || principal.Resource() != c.Resource || principal.Lineage() != projection.Lineage || principal.ReadStartedAt() != projection.ReadStartedAt || principal.ValidUntil() != projection.ValidUntil || principal.RequireScope(request.Scope) != nil {
		t.Fatal("USER-key resource decision lost distinct owner, key, caller or lineage", err)
	}
	if principal.RequireScope("identity:write") == nil || (oauth.UserAPIKeyResourcePrincipal{}).RequireScope(request.Scope) == nil {
		t.Fatal("resource decision broadened its exact selected scope")
	}
	if wire, err := json.Marshal(principal); err == nil || len(wire) != 0 {
		t.Fatal("resource principal became a transferable authority assertion")
	}
	copy := principal
	now = projection.ValidUntil
	if copy.RequireScope(request.Scope) == nil {
		t.Fatal("copied USER-key principal renewed original authority")
	}
	failure = oauth.ErrUnavailable
	if out, err := verifier.Verify(t.Context(), request); !errors.Is(err, oauth.ErrUnavailable) || out.Owner() != (apikey.Owner{}) || out.APIKeyActor() != "" || out.RequireScope(request.Scope) == nil {
		t.Fatal("authority failure returned old or partial USER-key metadata", err)
	}
}

func TestUserAPIKeyResourceRejectsForeignMalformedAndRenewedProjection(t *testing.T) {
	now := time.Now().UTC()
	c, initial := userAPIKeyResourceProjection(&now)
	c.Cache = oauth.ResourceCachePolicy{}
	for _, mode := range []string{"organization", "tenant", "owner-tenant", "client", "version", "resource", "issuer", "environment", "actor", "root", "root-version", "parent-version", "cycle", "parent-kind", "depth", "refresh", "future", "renewed", "token-expired", "key-expired", "key-no-expiry", "missing-scope", "unsorted-scopes"} {
		t.Run(mode, func(t *testing.T) {
			p := initial
			switch mode {
			case "organization":
				p.Owner, _ = apikey.NewOwner(apikey.OwnerSpec{TenantID: c.TenantID, Kind: apikey.OwnerOrganization, OrganizationID: "organization", Version: 2})
			case "tenant":
				p.TenantID = "foreign"
			case "owner-tenant":
				p.Owner, _ = apikey.NewOwner(apikey.OwnerSpec{TenantID: "foreign", Kind: apikey.OwnerUser, UserID: "user-owner", Version: 2})
			case "client":
				p.ClientID = "foreign"
			case "version":
				p.ClientVersion++
			case "resource":
				p.Resource = "https://foreign.example"
			case "issuer":
				p.Issuer, _ = oauth.NewIssuer("https://foreign.example")
			case "environment":
				p.Environment = "foreign"
			case "actor":
				p.APIKeyActor = "another-key"
			case "root":
				p.Lineage.RootID = ""
			case "root-version":
				p.Lineage.RootVersion = 0
			case "parent-version":
				p.Lineage.ParentVersion = 2
			case "cycle":
				p.Lineage.ParentID = p.Lineage.TokenID
			case "parent-kind":
				p.Lineage.ParentTokenType = oauth.APIKeyTokenType
			case "depth":
				p.Lineage.Depth = 5
			case "refresh":
				p.Kind = oauth.TokenRefresh
			case "future":
				p.ReadStartedAt = now.Add(time.Second)
			case "renewed":
				p.ValidUntil = now.Add(21 * time.Second)
			case "token-expired":
				p.TokenExpiresAt = now
			case "key-expired":
				p.CredentialExpiresAt = now
			case "key-no-expiry":
				p.CredentialExpiresAt = time.Time{}
			case "missing-scope":
				p.Scopes = []string{"identity:write"}
			case "unsorted-scopes":
				p.Scopes = []string{"identity:write", "identity:read"}
			}
			verifier, err := oauth.NewUserAPIKeyResourceVerifier(c, userAPIKeyResourceReader(func(context.Context, string) (oauth.UserAPIKeyResourceAccessProjection, error) { return p, nil }))
			if err != nil {
				t.Fatal(err)
			}
			out, err := verifier.Verify(t.Context(), oauth.ResourceVerifyRequest{AccessToken: "borrowed-user-key-access", Scope: "identity:read"})
			if err == nil || out.Owner() != (apikey.Owner{}) || out.APIKeyActor() != "" || out.RequireScope("identity:read") == nil {
				t.Fatal("foreign, malformed or renewed authority exposed a USER-key principal", err)
			}
		})
	}
}

func TestLegacyUserAPIKeyResourceExplicitNoExpiryRetainsOriginalDeadline(t *testing.T) {
	now := time.Now().UTC()
	c, projection := userAPIKeyResourceProjection(&now)
	projection.CredentialExpiresAt = time.Time{}
	projection.ReadStartedAt = now.Add(-5 * time.Second)
	projection.ValidUntil = projection.ReadStartedAt.Add(19 * time.Second)
	reads := 0
	verifier, err := oauth.NewLegacyUserAPIKeyResourceVerifier(c, userAPIKeyResourceReader(func(context.Context, string) (oauth.UserAPIKeyResourceAccessProjection, error) {
		reads++
		if reads > 1 {
			return oauth.UserAPIKeyResourceAccessProjection{}, oauth.ErrUnavailable
		}
		return projection, nil
	}))
	if err != nil {
		t.Fatal(err)
	}
	request := oauth.ResourceVerifyRequest{AccessToken: "borrowed-legacy-key-access", Scope: "identity:read"}
	cold, err := verifier.Verify(t.Context(), request)
	if err != nil || cold.Owner() != projection.Owner || cold.APIKeyActor() != projection.APIKeyActor || cold.ClientID() != c.ClientID || cold.Lineage() != projection.Lineage || cold.ReadStartedAt() != projection.ReadStartedAt || cold.ValidUntil() != projection.ValidUntil || cold.RequireScope(request.Scope) != nil || cold.RequireScope("identity:write") == nil {
		t.Fatal("explicit legacy authority invented an expiry or changed owner/key/caller/lineage", err)
	}
	now = now.Add(time.Second)
	warm, err := verifier.Verify(t.Context(), request)
	if err != nil || reads != 1 || warm.ValidUntil() != cold.ValidUntil() || warm.ReadStartedAt() != cold.ReadStartedAt() || warm.RequireScope(request.Scope) != nil {
		t.Fatal("legacy cache renewed original source evidence", err)
	}
	now = cold.ValidUntil()
	if warm.RequireScope(request.Scope) == nil || cold.RequireScope(request.Scope) == nil {
		t.Fatal("legacy principal copies outlived their original evidence")
	}
	if out, err := verifier.Verify(t.Context(), request); !errors.Is(err, oauth.ErrUnavailable) || out.Owner() != (apikey.Owner{}) || out.APIKeyActor() != "" || out.RequireScope(request.Scope) == nil {
		t.Fatal("expired legacy decision used stale fallback during authority outage", err)
	}
}

func TestUserAPIKeyResourceCacheRetainsOriginalCutoffAndDeniesExpiredOutage(t *testing.T) {
	now := time.Now().UTC()
	c, projection := userAPIKeyResourceProjection(&now)
	projection.ReadStartedAt = now.Add(-5 * time.Second)
	projection.ValidUntil = projection.ReadStartedAt.Add(19 * time.Second)
	projection.CredentialExpiresAt = now.Add(8 * time.Second)
	reads := 0
	verifier, err := oauth.NewUserAPIKeyResourceVerifier(c, userAPIKeyResourceReader(func(context.Context, string) (oauth.UserAPIKeyResourceAccessProjection, error) {
		reads++
		if reads > 1 {
			return oauth.UserAPIKeyResourceAccessProjection{}, oauth.ErrUnavailable
		}
		return projection, nil
	}))
	if err != nil {
		t.Fatal(err)
	}
	request := oauth.ResourceVerifyRequest{AccessToken: "borrowed-user-key-access", Scope: "identity:read"}
	cold, err := verifier.Verify(t.Context(), request)
	if err != nil || cold.ValidUntil() != projection.CredentialExpiresAt {
		t.Fatal("cold USER-key decision missed its earliest original expiry", err)
	}
	now = now.Add(time.Second)
	warm, err := verifier.Verify(t.Context(), request)
	if err != nil || reads != 1 || warm.Owner() != cold.Owner() || warm.APIKeyActor() != cold.APIKeyActor() || warm.ClientID() != cold.ClientID() || warm.Lineage() != cold.Lineage() || warm.ReadStartedAt() != cold.ReadStartedAt() || warm.ValidUntil() != cold.ValidUntil() || warm.RequireScope(request.Scope) != nil {
		t.Fatal("cache changed typed authority or renewed the original window", err)
	}
	for _, other := range []oauth.ResourceVerifyRequest{{AccessToken: request.AccessToken, Scope: "identity:write"}, {AccessToken: "other-access", Scope: request.Scope}} {
		if out, err := verifier.Verify(t.Context(), other); !errors.Is(err, oauth.ErrUnavailable) || out.Owner() != (apikey.Owner{}) {
			t.Fatal("USER-key cache crossed scope or token custody", err)
		}
	}
	now = cold.ValidUntil()
	if warm.RequireScope(request.Scope) == nil || cold.RequireScope(request.Scope) == nil {
		t.Fatal("copied cached USER-key decision survived its absolute cutoff")
	}
	if out, err := verifier.Verify(t.Context(), request); !errors.Is(err, oauth.ErrUnavailable) || out.Owner() != (apikey.Owner{}) || reads != 4 {
		t.Fatal("expired USER-key authority used stale fallback during outage", err)
	}
	now = projection.ReadStartedAt.Add(6 * time.Second)
	if out, err := verifier.Verify(t.Context(), request); !errors.Is(err, oauth.ErrUnavailable) || out.Owner() != (apikey.Owner{}) || reads != 5 {
		t.Fatal("clock rollback resurrected an observed-expired USER-key decision", err)
	}
}
