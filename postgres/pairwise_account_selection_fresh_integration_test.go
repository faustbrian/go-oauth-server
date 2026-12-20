//go:build integration && oauthflow

package oauthpostgres_test

import (
	"errors"
	"testing"

	identity "github.com/faustbrian/go-identity"
	oauth "github.com/faustbrian/go-oauth-server"
	oauthpg "github.com/faustbrian/go-oauth-server/postgres"
	"golang.org/x/oauth2"
)

func nativePairwiseFreshSelectionFixture(t *testing.T, faults ...*oauthCommitFault) selectAccountFixture {
	t.Helper()
	return nativePairwiseSelectionFixtureProfile(t, true, faults...)
}

func TestNativePairwiseSelectAccountMaxAgeZeroRequiresGenuineB2(t *testing.T) {
	x := nativePairwiseFreshSelectionFixture(t)
	before, beforeCSRF := x.selectedSignInAgain()
	verifier := oauth2.GenerateVerifier()
	request := consentPromptRequest(x.f, verifier)
	request.Request.Prompt, request.Request.MaxAge = "select_account", new(uint32(0))
	request.AccountSelection = &oauth.AccountSelectionBrowser{Scope: x.browser.Scope, Credential: x.browser.Credential}
	pending, err := x.service.Authorize(x.f.ctx, request)
	if err != nil || pending.Outcome != oauth.AccountSelectionRequired || pending.Request.MaxAge == nil || *pending.Request.MaxAge != 0 {
		t.Fatal("pairwise immediate freshness did not preserve original native account choice", err)
	}
	requirePairwiseSelectionBindings(t, x, pending, 0, 0)
	wire, err := pending.Continuation.Reveal()
	if err != nil {
		t.Fatal(err)
	}
	complete := oauth.ContinueRequest{TenantID: x.f.tenant, Session: x.f.browser, CSRF: x.f.csrf, ClientID: request.Request.ClientID, Continuation: wire, Origin: x.f.oauth.Protocol.Issuer.String(), Network: "192.0.2.1", Approve: true,
		AccountSelection: &oauth.AccountSelectionRequest{Browser: *request.AccountSelection, TargetSessionID: x.selectedID, TargetSession: x.selected, TargetCSRF: x.b.CSRF}}
	for _, variant := range []string{"missing", "old B1", "pre-request B2", "fresh A"} {
		switch variant {
		case "old B1":
			complete.AccountSelection.Reauthentication = &oauth.AccountSelectionReauthentication{Session: x.selected, CSRF: x.b.CSRF}
		case "pre-request B2":
			complete.AccountSelection.Reauthentication = &oauth.AccountSelectionReauthentication{Session: before, CSRF: beforeCSRF}
		case "fresh A":
			fresh, csrf := x.f.signInAgain()
			complete.AccountSelection.Reauthentication = &oauth.AccountSelectionReauthentication{Session: fresh, CSRF: csrf}
		}
		if out, err := x.service.Continue(x.f.ctx, complete); !errors.Is(err, oauth.ErrLoginRequired) || out.Code != (oauth.Token{}) {
			t.Fatalf("%s proof bypassed selected pairwise B reauthentication: %v", variant, err)
		}
		x.requireUnadopted(t, pending)
		requirePairwiseSelectionBindings(t, x, pending, 0, 0)
	}
	fresh, csrf := x.selectedSignInAgain()
	complete.AccountSelection.Reauthentication = &oauth.AccountSelectionReauthentication{Session: fresh, CSRF: x.b.CSRF}
	if out, err := x.service.Continue(x.f.ctx, complete); err == nil || out.Code != (oauth.Token{}) {
		t.Fatal("old B1 synchronizer replaced B2's current independent authority", err)
	}
	x.requireUnadopted(t, pending)
	requirePairwiseSelectionBindings(t, x, pending, 0, 0)
	complete.AccountSelection.Reauthentication.CSRF = csrf
	approved, err := x.service.Continue(x.f.ctx, complete)
	if err != nil || approved.Outcome != oauth.AuthorizationRedirect || approved.ExpiresAt.After(pending.ExpiresAt) {
		t.Fatal("genuine B2 did not complete original pairwise account choice", err)
	}
	requirePairwiseSelectionBindings(t, x, pending, 1, 1)
	selected, err := x.f.sessions.Get(x.f.ctx, x.b.Session)
	if err != nil {
		t.Fatal(err)
	}
	binding, _ := selected.Session.Bindings()
	var user, subject string
	if err := x.f.pool.Raw().QueryRow(x.f.ctx, `SELECT user_id,subject FROM oauth_store.subject_bindings`).Scan(&user, &subject); err != nil || user != string(binding.UserID) {
		t.Fatal("pairwise immediate selection persisted A instead of actual B", err)
	}
	verifyOriginalAuthenticationOutcome(t, x.f, x.service, x.child, request.Request, approved, verifier, authenticationAt(t, x.f, fresh), subject)
	if out, err := x.service.Continue(x.f.ctx, complete); err == nil || out.Code != (oauth.Token{}) {
		t.Fatal("pairwise fresh selection replay disclosed a second code", err)
	}
	requirePairwiseSelectionBindings(t, x, pending, 1, 1)
}

func TestNativePairwiseSelectAccountMaxAgeZeroChangedKeyDoesNotBind(t *testing.T) {
	x := nativePairwiseFreshSelectionFixture(t)
	pending, complete := x.beginFreshZero(t)
	policy := pairwisePolicy(t, x.f, 2, [32]byte{4, 5, 6})
	key, _ := policy.KeyRegistration(2)
	if err := x.store.InstallSubjectKey(x.f.ctx, key); err != nil {
		t.Fatal(err)
	}
	if err := x.store.ActivateSubjectKey(x.f.ctx, "subjects", 1, 2); err != nil {
		t.Fatal(err)
	}
	if out, err := x.service.Continue(x.f.ctx, complete); !errors.Is(err, oauth.ErrAccessDenied) || out.Code != (oauth.Token{}) {
		t.Fatal("fresh B2 replaced exact registered pairwise key authority", err)
	}
	x.requireUnadopted(t, pending)
	requirePairwiseSelectionBindings(t, x, pending, 0, 0)
}

func TestNativePairwiseSelectAccountMaxAgeZeroLostCommitRetainsB2Custody(t *testing.T) {
	fault := &oauthCommitFault{}
	x := nativePairwiseFreshSelectionFixture(t, fault)
	pending, complete := x.beginFreshZero(t)
	fault.armed.Store(true)
	lost, err := x.service.Continue(x.f.ctx, complete)
	if !fault.hit.Load() || err == nil || lost.Outcome != oauth.AuthorizationUnknown || lost.CommandID == "" || lost.Code != (oauth.Token{}) || lost.Continuation != (oauth.Token{}) {
		t.Fatal("lost pairwise B2 COMMIT exposed material", err)
	}
	query := oauthpg.RecoveryRequest{OperationID: "identity.oauth-server.continue", CommandID: lost.CommandID, ClientID: complete.ClientID, TenantID: x.f.tenant, Session: x.f.browser, Token: complete.Continuation, AccountSelectionSession: complete.AccountSelection.Reauthentication.Session}
	metadata, err := x.store.Recover(x.f.ctx, query)
	if err != nil || metadata.Outcome != identity.CommitOutcomeCommitted || metadata.CommandID != lost.CommandID {
		t.Fatal("original A and actual fresh B2 did not recover exact metadata", err)
	}
	query.AccountSelectionSession = x.selected
	if _, err := x.store.Recover(x.f.ctx, query); err == nil {
		t.Fatal("old enrolled B1 recovered actual B2's committed result")
	}
	if out, err := x.service.Continue(x.f.ctx, complete); err == nil || out.Code != (oauth.Token{}) {
		t.Fatal("unknown pairwise freshness retried or redelivered material", err)
	}
	requirePairwiseSelectionBindings(t, x, pending, 1, 1)
}

func TestNativePairwiseSelectAccountMaxAgeZeroDeclineRecoversOriginalActor(t *testing.T) {
	fault := &oauthCommitFault{}
	x := nativePairwiseFreshSelectionFixture(t, fault)
	pending, complete := x.beginFreshZero(t)
	complete.Approve, complete.AccountSelection = false, nil
	fault.armed.Store(true)
	lost, err := x.service.Continue(x.f.ctx, complete)
	if !fault.hit.Load() || err == nil || lost.Outcome != oauth.AuthorizationUnknown || lost.CommandID == "" || lost.Code != (oauth.Token{}) {
		t.Fatal("lost pairwise immediate decline did not retain uncertainty", err)
	}
	query := oauthpg.RecoveryRequest{OperationID: "identity.oauth-server.continue", CommandID: lost.CommandID, ClientID: complete.ClientID, TenantID: x.f.tenant, Session: x.f.browser, Token: complete.Continuation}
	metadata, err := x.store.Recover(x.f.ctx, query)
	if err != nil || metadata.Outcome != identity.CommitOutcomeCommitted || metadata.CommandID != lost.CommandID {
		t.Fatal("original A could not recover unbound pairwise immediate decline", err)
	}
	query.Session = x.selected
	if _, err := x.store.Recover(x.f.ctx, query); err == nil {
		t.Fatal("unchosen B recovered A's declined immediate flow")
	}
	requirePairwiseSelectionBindings(t, x, pending, 0, 0)
}

func TestNativePairwiseSelectAccountFreshnessRequiresExactOptIn(t *testing.T) {
	for _, profile := range []string{"ordinary pairwise", "fresh pairwise positive age"} {
		t.Run(profile, func(t *testing.T) {
			var x selectAccountFixture
			age := uint32(0)
			if profile == "fresh pairwise positive age" {
				x = nativePairwiseFreshSelectionFixture(t)
				age = 1
			} else {
				x = nativePairwiseSelectionFixture(t)
			}
			request := consentPromptRequest(x.f, oauth2.GenerateVerifier())
			request.Request.Prompt, request.Request.MaxAge = "select_account", &age
			request.AccountSelection = &oauth.AccountSelectionBrowser{Scope: x.browser.Scope, Credential: x.browser.Credential}
			if out, err := x.service.Authorize(x.f.ctx, request); err == nil || out.Code != (oauth.Token{}) || out.Continuation != (oauth.Token{}) {
				t.Fatal("unselected pairwise freshness disclosed native flow custody", err)
			}
			if age > 0 {
				observed, err := x.f.sessions.Get(x.f.ctx, x.a.Session)
				if err != nil {
					t.Fatal(err)
				}
				out, err := x.child.ValidateAuthorization(x.f.ctx, oauth.OIDCAuthorizationInput{Issuer: x.f.oauth.Protocol.Issuer, Environment: x.f.oauth.Protocol.Environment, Client: x.f.oauth.Protocol.Clients[0], Request: request.Request, Session: observed})
				if !errors.Is(err, oauth.ErrAccessDenied) || out.Accepted {
					t.Fatal("pairwise immediate extension silently admitted positive age", err)
				}
			}
			var grants, mappings int
			if err := x.f.pool.Raw().QueryRow(x.f.ctx, `SELECT (SELECT count(*) FROM oauth_store.grants),(SELECT count(*) FROM oauth_store.subject_bindings)`).Scan(&grants, &mappings); err != nil || grants != 0 || mappings != 0 {
				t.Fatal("unselected freshness wrote a grant or subject mapping", err)
			}
		})
	}
}
