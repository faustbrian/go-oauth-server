//go:build integration && oauthflow

package oauthpostgres_test

import (
	"context"
	"errors"
	"testing"
	"time"

	oauth "github.com/faustbrian/go-oauth-server"
	oauthpg "github.com/faustbrian/go-oauth-server/postgres"
	"golang.org/x/oauth2"
)

func TestNativePairwiseSelectAccountPositiveAgeUsesCurrentSelectedAuthentication(t *testing.T) {
	x := nativePairwisePositiveAgeSelectionFixture(t)
	verifier := oauth2.GenerateVerifier()
	request := consentPromptRequest(x.f, verifier)
	request.Request.Prompt, request.Request.MaxAge = "select_account", new(uint32(300))
	request.AccountSelection = &oauth.AccountSelectionBrowser{Scope: x.browser.Scope, Credential: x.browser.Credential}
	pending, err := x.service.Authorize(x.f.ctx, request)
	if err != nil || pending.Outcome != oauth.AccountSelectionRequired || pending.Request.MaxAge == nil || *pending.Request.MaxAge != 300 {
		t.Fatal("selected positive age did not retain original account-choice continuation", err)
	}
	requirePairwiseSelectionBindings(t, x, pending, 0, 0)
	wire, err := pending.Continuation.Reveal()
	if err != nil {
		t.Fatal(err)
	}
	complete := oauth.ContinueRequest{TenantID: x.f.tenant, Session: x.f.browser, CSRF: x.f.csrf, ClientID: request.Request.ClientID, Continuation: wire, Origin: x.f.oauth.Protocol.Issuer.String(), Network: "192.0.2.1", Approve: true,
		AccountSelection: &oauth.AccountSelectionRequest{Browser: *request.AccountSelection, TargetSessionID: x.selectedID, TargetSession: x.selected, TargetCSRF: x.b.CSRF}}
	approved, err := x.service.Continue(x.f.ctx, complete)
	if err != nil || approved.Outcome != oauth.AuthorizationRedirect || approved.ExpiresAt.After(pending.ExpiresAt) {
		t.Fatal("current enrolled B was forced to reauthenticate or lost original protocol custody", err)
	}
	verifyOriginalAuthenticationOutcome(t, x.f, x.service, x.child, request.Request, approved, verifier, authenticationAt(t, x.f, x.selected), pairwisePositiveSubject(t, x, pending))
}

func TestNativePairwiseSelectAccountPositiveAgeExpiredBRequiresGenuineB2(t *testing.T) {
	x := nativePairwisePositiveAgeSelectionFixture(t)
	authenticatedAt := authenticationAt(t, x.f, x.selected)
	waitAuthenticationBoundary(t, x.f, authenticatedAt.Add(2*time.Second))
	verifier := oauth2.GenerateVerifier()
	request := consentPromptRequest(x.f, verifier)
	request.Request.Prompt, request.Request.MaxAge = "select_account", new(uint32(2))
	request.AccountSelection = &oauth.AccountSelectionBrowser{Scope: x.browser.Scope, Credential: x.browser.Credential}
	pending, err := x.service.Authorize(x.f.ctx, request)
	if err != nil || pending.Outcome != oauth.AccountSelectionRequired {
		t.Fatal("original A authentication age replaced pending B account choice", err)
	}
	requirePairwiseSelectionBindings(t, x, pending, 0, 0)
	wire, err := pending.Continuation.Reveal()
	if err != nil {
		t.Fatal(err)
	}
	complete := oauth.ContinueRequest{TenantID: x.f.tenant, Session: x.f.browser, CSRF: x.f.csrf, ClientID: request.Request.ClientID, Continuation: wire, Origin: x.f.oauth.Protocol.Issuer.String(), Network: "192.0.2.1", Approve: true,
		AccountSelection: &oauth.AccountSelectionRequest{Browser: *request.AccountSelection, TargetSessionID: x.selectedID, TargetSession: x.selected, TargetCSRF: x.b.CSRF}}
	if out, err := x.service.Continue(x.f.ctx, complete); !errors.Is(err, oauth.ErrLoginRequired) || out.Code != (oauth.Token{}) {
		t.Fatal("expired selected B did not require genuine new authentication", err)
	}
	x.requireUnadopted(t, pending)
	requirePairwiseSelectionBindings(t, x, pending, 0, 0)
	wrong, csrf := x.f.signInAgain()
	complete.AccountSelection.Reauthentication = &oauth.AccountSelectionReauthentication{Session: wrong, CSRF: csrf}
	if out, err := x.service.Continue(x.f.ctx, complete); !errors.Is(err, oauth.ErrLoginRequired) || out.Code != (oauth.Token{}) {
		t.Fatal("fresh A replaced expired selected B", err)
	}
	x.requireUnadopted(t, pending)
	requirePairwiseSelectionBindings(t, x, pending, 0, 0)
	fresh, csrf := x.selectedSignInAgain()
	complete.AccountSelection.Reauthentication = &oauth.AccountSelectionReauthentication{Session: fresh, CSRF: csrf}
	approved, err := x.service.Continue(x.f.ctx, complete)
	if err != nil || approved.Outcome != oauth.AuthorizationRedirect || approved.ExpiresAt.After(pending.ExpiresAt) {
		t.Fatal("genuine B2 did not satisfy original selected positive-age request", err)
	}
	verifyOriginalAuthenticationOutcome(t, x.f, x.service, x.child, request.Request, approved, verifier, authenticationAt(t, x.f, fresh), pairwisePositiveSubject(t, x, pending))
}

func TestNativePairwiseSelectAccountPositiveAgeTerminalWaitRetainsOriginalContinuation(t *testing.T) {
	gate := &authenticationApplyGate{reached: make(chan struct{}), proceed: make(chan struct{})}
	x := nativePairwisePositiveAgeSelectionFixture(t, &oauthCommitFault{beforeWrite: gate.observe})
	gate.done = x.f.ctx.Done()
	authenticatedAt := authenticationAt(t, x.f, x.selected)
	verifier := oauth2.GenerateVerifier()
	request := consentPromptRequest(x.f, verifier)
	request.Request.Prompt, request.Request.MaxAge = "select_account", new(uint32(3))
	request.AccountSelection = &oauth.AccountSelectionBrowser{Scope: x.browser.Scope, Credential: x.browser.Credential}
	pending, err := x.service.Authorize(x.f.ctx, request)
	if err != nil || pending.Outcome != oauth.AccountSelectionRequired {
		t.Fatal("positive selected pending control", err)
	}
	requirePairwiseSelectionBindings(t, x, pending, 0, 0)
	wire, err := pending.Continuation.Reveal()
	if err != nil {
		t.Fatal(err)
	}
	complete := oauth.ContinueRequest{TenantID: x.f.tenant, Session: x.f.browser, CSRF: x.f.csrf, ClientID: request.Request.ClientID, Continuation: wire, Origin: x.f.oauth.Protocol.Issuer.String(), Network: "192.0.2.1", Approve: true,
		AccountSelection: &oauth.AccountSelectionRequest{Browser: *request.AccountSelection, TargetSessionID: x.selectedID, TargetSession: x.selected, TargetCSRF: x.b.CSRF}}
	blocker, err := x.f.pool.Raw().Begin(x.f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer blocker.Rollback(x.f.ctx)
	var blockerID uint32
	if err := blocker.QueryRow(x.f.ctx, `SELECT pg_backend_pid()`).Scan(&blockerID); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(x.f.ctx)
	defer cancel()
	type result struct {
		out oauth.AuthorizeResult
		err error
	}
	finished := make(chan result, 1)
	gate.armed.Store(true)
	go func() { out, err := x.service.Continue(ctx, complete); finished <- result{out, err} }()
	joined, released := false, false
	defer func() {
		cancel()
		if !released {
			close(gate.proceed)
		}
		_ = blocker.Rollback(x.f.ctx)
		if !joined {
			<-finished
		}
	}()
	select {
	case <-gate.reached:
	case <-x.f.ctx.Done():
		t.Fatal("selected attempt did not reach actual post-start Work")
	case got := <-finished:
		joined = true
		t.Fatal("selected attempt returned before actual post-start Work", got.err)
	}
	if _, err := blocker.Exec(x.f.ctx, `SELECT grant_id FROM oauth_store.grants FOR UPDATE`); err != nil {
		t.Fatal(err)
	}
	close(gate.proceed)
	released = true
	deadline := authenticatedAt.Add(3 * time.Second)
	for {
		var waiting int
		if err := x.f.pool.Raw().QueryRow(x.f.ctx, `SELECT count(*) FROM pg_stat_activity WHERE datname=current_database() AND $1=ANY(pg_blocking_pids(pid))`, blockerID).Scan(&waiting); err != nil {
			t.Fatal(err)
		}
		if waiting > 0 {
			break
		}
		if !time.Now().Before(deadline) {
			t.Fatal("selected Work did not reach actual grant lock before age expiry")
		}
		waitAuthenticationBoundary(t, x.f, time.Now().Add(10*time.Millisecond))
	}
	waitAuthenticationBoundary(t, x.f, deadline)
	if err := blocker.Rollback(x.f.ctx); err != nil {
		t.Fatal(err)
	}
	got := <-finished
	joined = true
	if !errors.Is(got.err, oauth.ErrLoginRequired) || got.out.Code != (oauth.Token{}) {
		t.Fatal("post-wait selected age did not deny with retained login_required", got.err)
	}
	x.requireUnadopted(t, pending)
	requirePairwiseSelectionBindings(t, x, pending, 0, 0)
	fresh, csrf := x.selectedSignInAgain()
	complete.AccountSelection.Reauthentication = &oauth.AccountSelectionReauthentication{Session: fresh, CSRF: csrf}
	approved, err := x.service.Continue(x.f.ctx, complete)
	if err != nil || approved.Outcome != oauth.AuthorizationRedirect || approved.ExpiresAt.After(pending.ExpiresAt) || approved.CommandID == got.out.CommandID {
		t.Fatal("fresh B2 could not resume original A continuation after classified terminal age expiry", err)
	}
	verifyOriginalAuthenticationOutcome(t, x.f, x.service, x.child, request.Request, approved, verifier, authenticationAt(t, x.f, fresh), pairwisePositiveSubject(t, x, pending))
}

func nativePairwisePositiveAgeSelectionFixture(t *testing.T, faults ...*oauthCommitFault) selectAccountFixture {
	t.Helper()
	x := nativePairwiseSelectionFixture(t, faults...)
	store, err := oauthpg.NewPairwiseMaxAgeAccountSelectionStore(x.f.pool, x.f.oauth, x.f.keys, x.accounts)
	if err != nil {
		t.Fatal(err)
	}
	core, err := oauth.NewService(x.f.oauth.Protocol, oauth.Dependencies{Sessions: x.f.sessions, Store: store, Clients: store})
	if err != nil {
		t.Fatal(err)
	}
	x.service, err = core.WithOIDC(x.child)
	if err != nil {
		t.Fatal(err)
	}
	x.store = store
	return x
}

func pairwisePositiveSubject(t *testing.T, x selectAccountFixture, pending oauth.AuthorizeResult) string {
	t.Helper()
	requirePairwiseSelectionBindings(t, x, pending, 1, 1)
	selected, err := x.f.sessions.Get(x.f.ctx, x.b.Session)
	if err != nil {
		t.Fatal(err)
	}
	binding, _ := selected.Session.Bindings()
	var user, subject string
	if err := x.f.pool.Raw().QueryRow(x.f.ctx, `SELECT user_id,subject FROM oauth_store.subject_bindings`).Scan(&user, &subject); err != nil || user != string(binding.UserID) {
		t.Fatal("pairwise positive age bound A instead of actual selected B", err)
	}
	return subject
}
