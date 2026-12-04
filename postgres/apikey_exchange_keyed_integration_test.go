//go:build integration && oauthflow

package oauthpostgres_test

import (
	"errors"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	oauth "github.com/faustbrian/go-oauth-server"
)

func TestNativeModernUSERKeyedExchangeSettlesOriginalIssuance(t *testing.T) {
	fault := &oauthCommitFault{}
	h := apiKeyExchangeFixture(t, fault)
	key := func(raw string) identity.IdempotencyKey {
		t.Helper()
		k, err := identity.NewIdempotencyKey([]byte(raw))
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	_, source := createAPIKeyExchangeSource(t, h, "m33-keyed-retry-source")
	root := oauth.TokenRequest{GrantType: oauth.TokenExchangeGrant, ClientID: h.client.ID, ClientAuthentication: h.basic,
		SubjectToken: source, SubjectTokenType: oauth.APIKeyTokenType, Resource: h.client.Resource, Scopes: []string{"identity:read", "identity:write"}, Network: "192.0.2.10"}
	fault.armed.Store(true)
	lost, err := h.service.ExchangeModernUserAPIKeyAccessKeyed(h.f.ctx, root, key("root-original"))
	if !fault.hit.Load() || !errors.Is(err, oauth.ErrUnavailable) || lost.Outcome != identity.CommitOutcomeUnknown || lost.CommandID == "" || lost.AccessToken != (oauth.Token{}) {
		t.Fatal("original committed issuance should have an uncertain reply", err)
	}
	replay := func(r oauth.TokenRequest, k string, command identity.CommandID) {
		t.Helper()
		res, err := h.service.ExchangeModernUserAPIKeyAccessKeyed(h.f.ctx, r, key(k))
		if err != nil || res.Outcome != identity.CommitOutcomeCommitted || !res.Replayed || res.CommandID != command || res.AccessToken != (oauth.Token{}) {
			t.Fatal("exact retry did not settle the original command without credentials", err)
		}
	}
	replay(root, "root-original", lost.CommandID)
	other := root
	other.Scopes = []string{"identity:read"}
	if changed, err := h.service.ExchangeModernUserAPIKeyAccessKeyed(h.f.ctx, other, key("root-original")); !errors.Is(err, oauth.ErrInvalidRequest) || changed.CommandID != "" {
		t.Fatal("changed scope must not adopt the same request key", err)
	}
	parent, err := h.service.ExchangeModernUserAPIKeyAccessKeyed(h.f.ctx, root, key("separate-parent"))
	if err != nil || parent.Outcome != identity.CommitOutcomeCommitted || parent.Replayed {
		t.Fatal("separate normal issuance did not commit", err)
	}
	parentWire, err := parent.AccessToken.Reveal()
	if err != nil {
		t.Fatal("parent credential not revealed once")
	}
	child := other
	child.SubjectToken, child.SubjectTokenType = parentWire, oauth.AccessTokenType
	firstChild, err := h.service.ExchangeModernUserAPIKeyAccessKeyed(h.f.ctx, child, key("child-original"))
	if err != nil || firstChild.Outcome != identity.CommitOutcomeCommitted || firstChild.Replayed {
		t.Fatal("normal child issuance did not commit", err)
	}
	replay(child, "child-original", firstChild.CommandID)
	var until time.Time
	if err := h.f.pool.Raw().QueryRow(h.f.ctx, `SELECT (api_key_source->>'ValidUntil')::timestamptz FROM oauth_store.grants WHERE grant_id=$1`, string(lost.CommandID)).Scan(&until); err != nil {
		t.Fatal("read original source validity", err)
	}
	timer := time.NewTimer(time.Until(until.Add(time.Millisecond)))
	defer timer.Stop()
	select {
	case <-timer.C:
	case <-h.f.ctx.Done():
		t.Fatal("original source validity did not expire within fixture budget")
	}
	replay(root, "root-original", lost.CommandID)
	var artifacts, effects int
	if err := h.f.pool.Raw().QueryRow(h.f.ctx, `SELECT (SELECT count(*) FROM oauth_store.artifacts),(SELECT count(*) FROM oauth_store.effects)`).Scan(&artifacts, &effects); err != nil || artifacts != 3 || effects != 3 {
		t.Fatal("retry produced an extra artifact or issuance effect", err)
	}
}
