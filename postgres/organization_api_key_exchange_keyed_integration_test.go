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
	organization "github.com/faustbrian/go-organization"
)

func organizationExchangeRequestKey(t *testing.T, name string) identity.IdempotencyKey {
	t.Helper()
	key, err := identity.NewIdempotencyKey([]byte(name))
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func assertOrganizationExchangeRetry(t *testing.T, f organizationKeyExchangeFixture, request oauth.TokenRequest, key identity.IdempotencyKey, command identity.CommandID) {
	t.Helper()
	out, err := f.h.service.ExchangeModernOrganizationAPIKeyAccessKeyed(f.h.f.ctx, request, key)
	if err != nil || out.Outcome != identity.CommitOutcomeCommitted || !out.Replayed || out.CommandID != command {
		t.Fatal("exact organization retry did not settle the original command", err)
	}
	if out.AccessToken != (oauth.Token{}) || out.RefreshToken != (oauth.Token{}) || out.IDToken != (oauth.IDToken{}) || !out.ExpiresAt.IsZero() || out.Resource != "" || out.Scopes != nil || out.IssuedTokenType != "" {
		t.Fatal("organization retry redisclosed credentials or issuance metadata")
	}
}

func TestNativeModernOrganizationKeyedExchangePreservesOwnerAndOriginalIssuance(t *testing.T) {
	fault := &oauthCommitFault{}
	f := organizationAPIKeyExchangeFixture(t, fault)
	key, source := createOrganizationExchangeSource(t, f, "m33-keyed-organization-source")
	request := oauth.TokenRequest{
		GrantType: oauth.TokenExchangeGrant, ClientID: f.h.client.ID, ClientAuthentication: f.h.basic,
		SubjectToken: source, SubjectTokenType: oauth.APIKeyTokenType, Resource: f.h.client.Resource,
		Scopes: []string{"identity:read", "identity:write"}, Network: "192.0.2.10",
	}
	rootKey := organizationExchangeRequestKey(t, "m33-keyed-organization-root")
	started := time.Now()
	first, err := f.h.service.ExchangeModernOrganizationAPIKeyAccessKeyed(f.h.f.ctx, request, rootKey)
	if err != nil || first.Outcome != identity.CommitOutcomeCommitted || first.Replayed || first.CommandID == "" || first.IssuedTokenType != oauth.AccessTokenType || first.RefreshToken != (oauth.Token{}) || first.IDToken != (oauth.IDToken{}) || !slices.Equal(first.Scopes, request.Scopes) || first.Resource != request.Resource || first.ExpiresAt.After(started.Add(5*time.Minute)) || first.ExpiresAt.After(key.ExpiresAt) {
		t.Fatal("organization keyed source did not issue restricted access-only authority", err)
	}
	firstID := checkOrganizationKeyLineage(t, f, first, key, 1, string(key.ID))
	firstWire, err := first.AccessToken.Reveal()
	if err != nil {
		t.Fatal(err)
	}
	assertOrganizationExchangeRetry(t, f, request, rootKey, first.CommandID)
	wrongCaller := request
	wrongCaller.ClientAuthentication = f.otherBasic
	if out, err := f.h.service.ExchangeModernOrganizationAPIKeyAccessKeyed(f.h.f.ctx, wrongCaller, rootKey); !errors.Is(err, oauth.ErrInvalidClient) || out.CommandID != "" || out.AccessToken != (oauth.Token{}) {
		t.Fatal("foreign Basic authentication acquired organization command custody", err)
	}
	callerCommand := request
	callerCommand.CommandID = first.CommandID
	if out, err := f.h.service.ExchangeModernOrganizationAPIKeyAccessKeyed(f.h.f.ctx, callerCommand, rootKey); !errors.Is(err, oauth.ErrInvalidRequest) || out.AccessToken != (oauth.Token{}) {
		t.Fatal("keyed organization exchange accepted a caller-selected command", err)
	}
	for _, field := range []string{"scopes", "network"} {
		t.Run("changed-"+field, func(t *testing.T) {
			changed := request
			if field == "scopes" {
				changed.Scopes = []string{"identity:read"}
			} else {
				changed.Network = "192.0.2.11"
			}
			out, err := f.h.service.ExchangeModernOrganizationAPIKeyAccessKeyed(f.h.f.ctx, changed, rootKey)
			if !errors.Is(err, oauth.ErrInvalidRequest) || out.CommandID != "" || out.AccessToken != (oauth.Token{}) {
				t.Fatal("changed organization intent adopted the original request key", err)
			}
		})
	}

	remove, err := f.owner.PrepareRemoveMember(f.h.f.ctx, organization.MemberRequest{
		Authentication: organization.Authentication{TenantID: f.manager.TenantID, Bearer: f.manager.Bearer},
		CommandID:      organizationExchangeCommand(t), OrganizationID: f.id, UserID: f.h.user,
		OrganizationVersion: 2, MemberVersion: 1, CorrelationID: "m33-keyed-remove-creator",
	}, "192.0.2.11")
	if err != nil {
		t.Fatal(err)
	}
	if out, err := f.owner.Execute(f.h.f.ctx, remove); err != nil || out.Receipt.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("genuine organization creator departure", err)
	}
	if _, err := f.h.keys.Update(f.h.f.ctx, apikey.UpdateRequest{
		Authentication: f.h.manager, IdempotencyKey: organizationExchangeRequestKey(t, "m33-keyed-removed-creator"),
		KeyID: key.ID, ExpectedVersion: key.Version, Name: "departed creator", Permissions: slices.Clone(key.Grant), Network: "192.0.2.11",
	}); err == nil {
		t.Fatal("departed creator retained management authority")
	}
	assertOrganizationExchangeRetry(t, f, request, rootKey, first.CommandID)

	childRequest := request
	childRequest.SubjectToken, childRequest.SubjectTokenType = firstWire, oauth.AccessTokenType
	childRequest.Scopes = []string{"identity:read"}
	childKey := organizationExchangeRequestKey(t, "m33-keyed-organization-child")
	child, err := f.h.service.ExchangeModernOrganizationAPIKeyAccessKeyed(f.h.f.ctx, childRequest, childKey)
	if err != nil || child.Outcome != identity.CommitOutcomeCommitted || child.Replayed || child.CommandID == first.CommandID || child.ExpiresAt.After(first.ExpiresAt) || !slices.Equal(child.Scopes, childRequest.Scopes) {
		t.Fatal("creator departure revoked organization authority or child widened it", err)
	}
	childID := checkOrganizationKeyLineage(t, f, child, key, 2, firstID)
	childWire, err := child.AccessToken.Reveal()
	if err != nil {
		t.Fatal(err)
	}
	assertOrganizationExchangeRetry(t, f, childRequest, childKey, child.CommandID)
	changedParent := childRequest
	changedParent.SubjectToken = childWire
	if out, err := f.h.service.ExchangeModernOrganizationAPIKeyAccessKeyed(f.h.f.ctx, changedParent, childKey); !errors.Is(err, oauth.ErrInvalidRequest) || out.CommandID != "" || out.AccessToken != (oauth.Token{}) {
		t.Fatal("different genuine organization parent adopted original child custody", err)
	}
	for _, token := range []struct {
		wire, id, parent string
		depth            uint8
	}{{firstWire, firstID, string(key.ID), 1}, {childWire, childID, firstID, 2}} {
		principal, err := f.resource.Verify(f.h.f.ctx, oauth.ResourceVerifyRequest{AccessToken: token.wire, Scope: "identity:read"})
		if err != nil || principal.RequireScope("identity:read") != nil || principal.Owner() != key.Owner || principal.Owner().Spec().Kind != apikey.OwnerOrganization || principal.Owner().Spec().UserID != "" || principal.APIKeyActor() != key.ID || principal.TenantID() != key.Owner.Spec().TenantID || principal.ClientID() != f.h.client.ID || principal.Resource() != f.h.client.Resource || principal.Lineage().RootID != key.RootID || principal.Lineage().RootVersion != key.RootVersion || principal.Lineage().TokenID != token.id || principal.Lineage().ParentID != token.parent || principal.Lineage().Depth != token.depth {
			t.Fatal("keyed resource authorization lost owner/actor/tenant/caller separation", err)
		}
		if token.depth == 2 && principal.RequireScope("identity:write") == nil {
			t.Fatal("narrowed organization child retained parent write permission")
		}
		out, err := f.h.service.Introspect(f.h.f.ctx, oauth.IntrospectRequest{ClientID: f.h.client.ID, ClientAuthentication: f.h.basic, Token: token.wire})
		if err != nil || !out.Active || out.Subject != oauth.ClientSubject(f.h.client.ID) || out.ClientID != f.h.client.ID || out.Resource != f.h.client.Resource {
			t.Fatal("keyed organization introspection fabricated a human subject", err)
		}
	}
	broader := childRequest
	broader.SubjectToken, broader.Scopes = childWire, []string{"identity:write"}
	if out, err := f.h.service.ExchangeModernOrganizationAPIKeyAccessKeyed(f.h.f.ctx, broader, organizationExchangeRequestKey(t, "m33-keyed-child-widening")); err == nil || out.AccessToken != (oauth.Token{}) {
		t.Fatal("keyed organization descendant recovered removed permission")
	}

	fault.armed.Store(true)
	lostKey := organizationExchangeRequestKey(t, "m33-keyed-organization-lost-ack")
	lost, err := f.h.service.ExchangeModernOrganizationAPIKeyAccessKeyed(f.h.f.ctx, request, lostKey)
	if !fault.hit.Load() || !errors.Is(err, oauth.ErrUnavailable) || lost.Outcome != identity.CommitOutcomeUnknown || lost.CommandID == "" || lost.AccessToken != (oauth.Token{}) {
		t.Fatal("organization lost acknowledgement did not retain original command without credentials", err)
	}
	assertOrganizationExchangeRetry(t, f, request, lostKey, lost.CommandID)
	var artifacts, effects int
	if err := f.h.f.pool.Raw().QueryRow(f.h.f.ctx, `SELECT (SELECT count(*) FROM oauth_store.artifacts),(SELECT count(*) FROM oauth_store.effects)`).Scan(&artifacts, &effects); err != nil || artifacts != 3 || effects != 3 {
		t.Fatal("organization retries repeated issuance artifacts or effects", err)
	}
}

func TestNativeModernOrganizationKeyedExchangeRejectsWithdrawnAuthority(t *testing.T) {
	for _, withdrawal := range []string{"organization", "key", "parent"} {
		t.Run(withdrawal, func(t *testing.T) {
			f := organizationAPIKeyExchangeFixture(t)
			key, source := createOrganizationExchangeSource(t, f, "m33-keyed-withdrawal-source")
			rootRequest := oauth.TokenRequest{
				GrantType: oauth.TokenExchangeGrant, ClientID: f.h.client.ID, ClientAuthentication: f.h.basic,
				SubjectToken: source, SubjectTokenType: oauth.APIKeyTokenType, Resource: f.h.client.Resource,
				Scopes: []string{"identity:read", "identity:write"}, Network: "192.0.2.10",
			}
			rootKey := organizationExchangeRequestKey(t, "m33-keyed-withdrawal-root")
			root, err := f.h.service.ExchangeModernOrganizationAPIKeyAccessKeyed(f.h.f.ctx, rootRequest, rootKey)
			if err != nil {
				t.Fatal("genuine organization root before withdrawal", err)
			}
			rootWire, err := root.AccessToken.Reveal()
			if err != nil {
				t.Fatal(err)
			}
			var originalSource string
			if withdrawal != "parent" {
				if err := f.h.f.pool.Raw().QueryRow(f.h.f.ctx, `SELECT api_key_source::text FROM oauth_store.grants WHERE grant_id=$1`, string(root.CommandID)).Scan(&originalSource); err != nil {
					t.Fatal("read original organization root verification window", err)
				}
			}
			childRequest := rootRequest
			childRequest.SubjectToken, childRequest.SubjectTokenType, childRequest.Scopes = rootWire, oauth.AccessTokenType, []string{"identity:read"}
			childKey := organizationExchangeRequestKey(t, "m33-keyed-withdrawal-child")
			child, err := f.h.service.ExchangeModernOrganizationAPIKeyAccessKeyed(f.h.f.ctx, childRequest, childKey)
			if err != nil {
				t.Fatal("genuine organization child before withdrawal", err)
			}
			childWire, err := child.AccessToken.Reveal()
			if err != nil {
				t.Fatal(err)
			}
			if principal, err := f.resource.Verify(f.h.f.ctx, oauth.ResourceVerifyRequest{AccessToken: childWire, Scope: "identity:read"}); err != nil || principal.RequireScope("identity:read") != nil {
				t.Fatal("organization child unavailable before withdrawal", err)
			}
			switch withdrawal {
			case "organization":
				// Use the existing owner epoch failure injection, not a fabricated
				// public archive workflow or a caller-owned organization snapshot.
				if _, err := f.h.f.pool.Raw().Exec(f.h.f.ctx, `UPDATE organization.organizations SET state='archived',version=version+1 WHERE tenant_id=$1 AND organization_id=$2`, baselineTenant, string(f.id)); err != nil {
					t.Fatal(err)
				}
			case "key":
				out, err := f.h.keys.Revoke(f.h.f.ctx, apikey.Revocation{
					Authentication: f.manager, IdempotencyKey: organizationExchangeRequestKey(t, "m33-keyed-withdrawal-revoke-key"),
					KeyID: key.ID, ExpectedVersion: key.Version, Network: "192.0.2.11",
				})
				if err != nil || out.Outcome != identity.CommitOutcomeCommitted {
					t.Fatal("genuine organization owner key withdrawal", err)
				}
			case "parent":
				out, err := f.h.service.Revoke(f.h.f.ctx, oauth.RevokeRequest{ClientID: f.h.client.ID, ClientAuthentication: f.h.basic, Token: rootWire, Hint: oauth.TokenAccess, Network: "192.0.2.10"})
				if err != nil || out.Outcome != identity.CommitOutcomeCommitted {
					t.Fatal("genuine caller parent withdrawal", err)
				}
			}
			if withdrawal != "parent" {
				type rootHistory struct {
					source                     string
					createdAt, expiresAt       time.Time
					grants, artifacts, effects int
					verificationFresh          bool
				}
				readHistory := func() rootHistory {
					t.Helper()
					var history rootHistory
					if err := f.h.f.pool.Raw().QueryRow(f.h.f.ctx, `SELECT api_key_source::text,created_at,expires_at,
 (SELECT count(*) FROM oauth_store.grants),(SELECT count(*) FROM oauth_store.artifacts),(SELECT count(*) FROM oauth_store.effects),
 clock_timestamp()<(api_key_source->>'ValidUntil')::timestamptz
 FROM oauth_store.grants WHERE grant_id=$1`, string(root.CommandID)).Scan(&history.source, &history.createdAt, &history.expiresAt, &history.grants, &history.artifacts, &history.effects, &history.verificationFresh); err != nil {
						t.Fatal("read original root custody and issuance totals", err)
					}
					return history
				}
				before := readHistory()
				if before.source != originalSource || !before.verificationFresh {
					t.Fatal("root retry must exercise the unchanged original verification before its real expiry")
				}
				assertOrganizationExchangeRetry(t, f, rootRequest, rootKey, root.CommandID)
				after := readHistory()
				if !after.verificationFresh || after.source != originalSource || !after.createdAt.Equal(before.createdAt) || !after.expiresAt.Equal(before.expiresAt) || after.grants != before.grants || after.artifacts != before.artifacts || after.effects != before.effects {
					t.Fatal("fresh-window root retry changed original time, source custody or issuance effects")
				}
				if out, err := f.h.service.ExchangeModernOrganizationAPIKeyAccessKeyed(f.h.f.ctx, rootRequest, organizationExchangeRequestKey(t, "m33-keyed-withdrawn-fresh-root")); err == nil || out.AccessToken != (oauth.Token{}) {
					t.Fatal("withdrawn organization/key admitted fresh initial-key authority")
				}
				denied := readHistory()
				if denied.source != originalSource || !denied.createdAt.Equal(before.createdAt) || !denied.expiresAt.Equal(before.expiresAt) || denied.grants != before.grants || denied.artifacts != before.artifacts || denied.effects != before.effects {
					t.Fatal("denied fresh initial-key exchange changed original custody or issued a grant/token/effect")
				}
			}
			assertOrganizationExchangeRetry(t, f, childRequest, childKey, child.CommandID)
			if out, err := f.h.service.ExchangeModernOrganizationAPIKeyAccessKeyed(f.h.f.ctx, childRequest, organizationExchangeRequestKey(t, "m33-keyed-withdrawn-fresh-command")); err == nil || out.AccessToken != (oauth.Token{}) {
				t.Fatal("withdrawn organization/key/parent admitted a fresh keyed exchange")
			}
			if principal, err := f.resource.Verify(f.h.f.ctx, oauth.ResourceVerifyRequest{AccessToken: childWire, Scope: "identity:read"}); err == nil || principal.Owner() != (apikey.Owner{}) || principal.RequireScope("identity:read") == nil {
				t.Fatal("withdrawn organization/key/parent retained public resource authority")
			}
			if out, err := f.h.service.Introspect(f.h.f.ctx, oauth.IntrospectRequest{ClientID: f.h.client.ID, ClientAuthentication: f.h.basic, Token: childWire}); err != nil || out.Active || out.Subject != "" || out.ClientID != "" || out.Resource != "" || out.Scopes != nil || !out.ExpiresAt.IsZero() {
				t.Fatal("withdrawn organization authority retained introspection metadata", err)
			}
		})
	}
}
