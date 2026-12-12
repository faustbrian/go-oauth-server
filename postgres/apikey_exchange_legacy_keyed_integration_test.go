//go:build integration && oauthflow

package oauthpostgres_test

import (
	"bytes"
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/apikey"
	oauth "github.com/faustbrian/go-oauth-server"
	oauthpostgres "github.com/faustbrian/go-oauth-server/postgres"
)

type nativeLegacyUserKeyedStore interface {
	LegacyUserAPIKeyExchangeEnabled() bool
	LegacyUserAPIKeyExchangeRecoveryEnabled() bool
	ExchangeLegacyUserAPIKeyAccessKeyed(context.Context, oauth.TokenCommand, identity.IdempotencyKey) (oauth.TokenResult, error)
}

func TestNativeLegacyUSERKeyedExchangePreservesOriginalCustodyAndRevocation(t *testing.T) {
	fault := &oauthCommitFault{}
	h := legacyAPIKeyExchangeFixture(t, fault)
	h, other, otherBasic := withForeignAPIKeyBasicClient(t, h)
	selected, ok := any(h.store).(nativeLegacyUserKeyedStore)
	if !ok || !selected.LegacyUserAPIKeyExchangeEnabled() || !selected.LegacyUserAPIKeyExchangeRecoveryEnabled() {
		t.Fatal("actual legacy USER owner does not provide selected native keyed exchange")
	}
	imported, _, source := importLegacyExchangeSource(t, h)
	if len(source) != 4096 || imported.Record.Owner.Spec().Kind != apikey.OwnerUser || !imported.Record.ExpiresAt.IsZero() {
		t.Fatal("fixture did not preserve actual historical USER source and absent expiry")
	}
	request := oauth.TokenRequest{GrantType: oauth.TokenExchangeGrant, ClientID: h.client.ID, ClientAuthentication: h.basic,
		SubjectToken: source, SubjectTokenType: oauth.APIKeyTokenType, Resource: h.client.Resource,
		Scopes: slices.Clone(imported.Record.Grant), Network: "192.0.2.10"}
	exchange := func(r oauth.TokenRequest, name string) (oauth.TokenResult, error) {
		t.Helper()
		client := h.client
		if r.ClientID == other.ID {
			client = other
		}
		return selected.ExchangeLegacyUserAPIKeyAccessKeyed(h.f.ctx, oauth.TokenCommand{Client: client, Request: r}, organizationExchangeRequestKey(t, name))
	}
	// Compare actual native history, including protected counters and retained
	// command custody, without printing verifier material or encrypted payloads.
	history := func() []byte {
		t.Helper()
		var digest []byte
		const snapshot = `SELECT sha256(convert_to(jsonb_build_object(
 'grants',(SELECT jsonb_agg(to_jsonb(g) ORDER BY grant_id) FROM oauth_store.grants g),
 'artifacts',(SELECT jsonb_agg(to_jsonb(a) ORDER BY artifact_id) FROM oauth_store.artifacts a),
 'effects',(SELECT jsonb_agg(to_jsonb(e) ORDER BY tenant_id,command_id) FROM oauth_store.effects e),
 'keys',(SELECT jsonb_agg(to_jsonb(k) ORDER BY tenant_id,configuration_id,key_id) FROM identity_api_keys.keys k),
 'key_effects',(SELECT jsonb_agg(to_jsonb(e) ORDER BY command_id) FROM identity_api_keys.command_effects e),
 'commands',(SELECT jsonb_agg(to_jsonb(c) ORDER BY command_id) FROM identity.commands c),
 'counter_windows',(SELECT jsonb_agg(to_jsonb(c) ORDER BY to_jsonb(c)::text) FROM risk_store.counter_windows c),
 'counter_charges',(SELECT jsonb_agg(to_jsonb(c) ORDER BY to_jsonb(c)::text) FROM risk_store.counter_charges c),
 'counter_snapshots',(SELECT jsonb_agg(to_jsonb(c) ORDER BY to_jsonb(c)::text) FROM risk_store.counter_snapshots c),
 'issued_evidence',(SELECT jsonb_agg(to_jsonb(c) ORDER BY to_jsonb(c)::text) FROM risk_store.issued_evidence c)
 )::text,'UTF8'))`
		if err := h.f.pool.Raw().QueryRow(h.f.ctx, snapshot).Scan(&digest); err != nil {
			t.Fatal("read native immutable issuance/admission history", err)
		}
		return digest
	}
	replay := func(r oauth.TokenRequest, name string, command identity.CommandID) {
		t.Helper()
		before := history()
		out, err := exchange(r, name)
		if err != nil || out.Outcome != identity.CommitOutcomeCommitted || !out.Replayed || out.CommandID != command {
			t.Fatal("exact legacy retry did not settle the original committed command", err)
		}
		if out.AccessToken != (oauth.Token{}) || out.RefreshToken != (oauth.Token{}) || out.IDToken != (oauth.IDToken{}) || !out.ExpiresAt.IsZero() || out.Resource != "" || out.Scopes != nil || out.IssuedTokenType != "" {
			t.Fatal("legacy retry redisclosed credential or issuance metadata")
		}
		if !bytes.Equal(before, history()) {
			t.Fatal("legacy retry renewed native source time, admission, command custody or issuance")
		}
	}
	for _, invalid := range []struct {
		tokenType string
		length    int
	}{{oauth.APIKeyTokenType, 4097}, {oauth.AccessTokenType, 2049}} {
		bad := request
		bad.SubjectTokenType, bad.SubjectToken = invalid.tokenType, strings.Repeat("B", invalid.length)
		before := history()
		if out, err := exchange(bad, "m33-keyed-legacy-over-bound"); !errors.Is(err, oauth.ErrInvalidRequest) || out.CommandID != "" || out.AccessToken != (oauth.Token{}) {
			t.Fatal("legacy initial-key or access-descendant bound changed", err)
		}
		if !bytes.Equal(before, history()) {
			t.Fatal("over-bound legacy request reached native admission or verification")
		}
	}
	fault.armed.Store(true)
	lost, err := exchange(request, "m33-keyed-legacy-lost-root")
	if !fault.hit.Load() || !errors.Is(err, oauth.ErrUnavailable) || lost.Outcome != identity.CommitOutcomeUnknown || lost.CommandID == "" || lost.AccessToken != (oauth.Token{}) {
		t.Fatal("legacy root lost acknowledgement did not retain original command without credentials", err)
	}
	replay(request, "m33-keyed-legacy-lost-root", lost.CommandID)
	for _, field := range []string{"scope", "source", "network"} {
		changed := request
		switch field {
		case "scope":
			changed.Scopes = []string{"identity:read"}
		case "source":
			changed.SubjectToken = "!" + source[1:]
		case "network":
			changed.Network = "192.0.2.11"
		}
		if out, err := exchange(changed, "m33-keyed-legacy-lost-root"); !errors.Is(err, oauth.ErrInvalidRequest) || out.CommandID != "" || out.AccessToken != (oauth.Token{}) {
			t.Fatal("changed legacy source or intent adopted original command", field, err)
		}
	}
	for _, credentials := range []string{"missing", "foreign-secret", "foreign-client"} {
		wrong := request
		switch credentials {
		case "missing":
			wrong.ClientAuthentication = oauth.ClientAuthentication{}
		case "foreign-secret":
			wrong.ClientAuthentication = otherBasic
		case "foreign-client":
			wrong.ClientID, wrong.ClientAuthentication = other.ID, otherBasic
		}
		if out, err := exchange(wrong, "m33-keyed-legacy-lost-root"); err == nil || out.CommandID != "" || out.AccessToken != (oauth.Token{}) {
			t.Fatal("missing or foreign current Basic custody disclosed original legacy command", credentials, err)
		}
	}
	parent, err := exchange(request, "m33-keyed-legacy-known-parent")
	if err != nil || parent.Outcome != identity.CommitOutcomeCommitted || parent.Replayed || parent.IssuedTokenType != oauth.AccessTokenType || !slices.Equal(parent.Scopes, request.Scopes) || parent.ExpiresAt.After(time.Now().Add(5*time.Minute)) {
		t.Fatal("separate legacy parent did not issue actual bounded authority", err)
	}
	parentID := checkAPIKeyLineage(t, h, parent, imported.Record, 1, string(imported.Record.ID), oauth.APIKeyTokenType)
	parentWire, err := parent.AccessToken.Reveal()
	if err != nil {
		t.Fatal(err)
	}
	childRequest := request
	childRequest.SubjectToken, childRequest.SubjectTokenType, childRequest.Scopes = parentWire, oauth.AccessTokenType, []string{"identity:read"}
	fault.hit.Store(false)
	fault.armed.Store(true)
	lostChild, err := exchange(childRequest, "m33-keyed-legacy-lost-child")
	// An opaque parent has no new API-key verification attempt to reconcile.
	// This native boundary preserves the coordinator error for the child commit.
	var childUnknown identity.UnknownCommitError
	if !fault.hit.Load() || !errors.As(err, &childUnknown) || lostChild.Outcome != identity.CommitOutcomeUnknown || lostChild.CommandID == "" || childUnknown.CommandID != lostChild.CommandID ||
		lostChild.AccessToken != (oauth.Token{}) || lostChild.RefreshToken != (oauth.Token{}) || lostChild.IDToken != (oauth.IDToken{}) {
		t.Fatal("legacy narrowed child lost acknowledgement lost original command custody", err)
	}
	replay(childRequest, "m33-keyed-legacy-lost-child", lostChild.CommandID)
	child, err := exchange(childRequest, "m33-keyed-legacy-known-child")
	if err != nil || child.Outcome != identity.CommitOutcomeCommitted || child.Replayed || child.ExpiresAt.After(parent.ExpiresAt) || !slices.Equal(child.Scopes, childRequest.Scopes) {
		t.Fatal("legacy keyed child widened its actual parent", err)
	}
	checkAPIKeyLineage(t, h, child, imported.Record, 2, parentID, oauth.AccessTokenType)
	childWire, err := child.AccessToken.Reveal()
	if err != nil {
		t.Fatal(err)
	}
	resource, err := oauthpostgres.NewLegacyUserAPIKeyResourceVerifier(h.f.pool, h.f.oauth, h.f.keys, resourcePolicy(h.f, h.client))
	if err != nil {
		t.Fatal(err)
	}
	principal, err := resource.Verify(h.f.ctx, oauth.ResourceVerifyRequest{AccessToken: childWire, Scope: "identity:read"})
	if err != nil || principal.Owner() != imported.Record.Owner || principal.APIKeyActor() != imported.Record.ID || principal.ClientID() != h.client.ID || principal.TenantID() != h.f.tenant || principal.RequireScope("identity:read") != nil || principal.RequireScope("identity:write") == nil {
		t.Fatal("keyed legacy resource lost USER owner/key actor/caller or narrowed permission", err)
	}
	broader := childRequest
	broader.SubjectToken, broader.Scopes = childWire, []string{"identity:write"}
	if out, err := exchange(broader, "m33-keyed-legacy-child-widening"); err == nil || out.AccessToken != (oauth.Token{}) {
		t.Fatal("legacy descendant recovered a removed parent scope")
	}
	revoked, err := h.keys.Revoke(h.f.ctx, apikey.Revocation{Authentication: h.manager, IdempotencyKey: organizationExchangeRequestKey(t, "m33-keyed-legacy-revoke"), KeyID: imported.Record.ID, ExpectedVersion: imported.Record.Version, Network: "192.0.2.10"})
	if err != nil || revoked.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("actual imported USER source withdrawal", err)
	}
	replay(request, "m33-keyed-legacy-lost-root", lost.CommandID)
	replay(childRequest, "m33-keyed-legacy-lost-child", lostChild.CommandID)
	for _, fresh := range []struct {
		name    string
		request oauth.TokenRequest
	}{{"root", request}, {"descendant", childRequest}} {
		// Root-source admission and descendant lineage report different typed
		// denials. Neither may accept malformed input as evidence of revocation.
		out, err := exchange(fresh.request, "m33-keyed-legacy-fresh-after-revoke-"+fresh.name)
		if (!errors.Is(err, oauth.ErrAccessDenied) && !errors.Is(err, oauth.ErrInvalidGrant)) || out.AccessToken != (oauth.Token{}) || out.RefreshToken != (oauth.Token{}) || out.IDToken != (oauth.IDToken{}) {
			t.Fatal("withdrawn imported root did not deny fresh legacy authority", fresh.name, err)
		}
	}
	for _, wire := range []string{parentWire, childWire} {
		requireInvalidUserAPIKeyResource(t, resource, h.f.ctx, wire)
	}
	var until time.Time
	if err := h.f.pool.Raw().QueryRow(h.f.ctx, `SELECT (api_key_source->>'ValidUntil')::timestamptz FROM oauth_store.grants WHERE grant_id=$1`, string(lost.CommandID)).Scan(&until); err != nil {
		t.Fatal(err)
	}
	if wait := time.Until(until.Add(time.Millisecond)); wait > 0 {
		timer := time.NewTimer(wait)
		defer timer.Stop()
		select {
		case <-timer.C:
		case <-h.f.ctx.Done():
			t.Fatal("original legacy verification did not expire within fixture budget")
		}
	}
	replay(request, "m33-keyed-legacy-lost-root", lost.CommandID)
	replay(childRequest, "m33-keyed-legacy-lost-child", lostChild.CommandID)
	// Each root issuance creates a grant. Narrowed descendants add access
	// artifacts to the same parent grant, not independent grants.
	var grants, artifacts, originalArtifacts, descendants, effects, originalEffects int
	if err := h.f.pool.Raw().QueryRow(h.f.ctx, `SELECT
 (SELECT count(*) FROM oauth_store.grants),
 (SELECT count(*) FROM oauth_store.artifacts),
 (SELECT count(*) FROM oauth_store.artifacts WHERE kind=$6 AND issued_by IN ($1,$2,$3,$4)),
 (SELECT count(*) FROM oauth_store.artifacts WHERE grant_id=$2 AND parent_artifact_id=$5 AND issued_by IN ($3,$4)),
 (SELECT count(*) FROM oauth_store.effects),
 (SELECT count(*) FROM oauth_store.effects WHERE command_id IN ($1,$2,$3,$4))`,
		string(lost.CommandID), string(parent.CommandID), string(lostChild.CommandID), string(child.CommandID), parentID, int16(oauth.TokenAccess)).Scan(
		&grants, &artifacts, &originalArtifacts, &descendants, &effects, &originalEffects); err != nil || grants != 2 || artifacts != 4 ||
		originalArtifacts != 4 || descendants != 2 || effects != 4 || originalEffects != 4 {
		t.Fatal("legacy retries changed the two original grants or four exact issuance effects", grants, artifacts, originalArtifacts, descendants, effects, originalEffects, err)
	}
}
