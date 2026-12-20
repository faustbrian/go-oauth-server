//go:build integration && oauthflow

package oauthpostgres_test

import (
	"errors"
	"testing"

	"github.com/faustbrian/go-identity/session"
	oauth "github.com/faustbrian/go-oauth-server"
	"golang.org/x/oauth2"
)

func TestNativeOIDCLoginConsentPromptRequiresBothOriginalAuthorities(t *testing.T) {
	for _, prompt := range []string{"login consent", "consent login"} {
		t.Run(prompt, func(t *testing.T) {
			f := passwordFixture(t)
			service, child, _ := consentPromptFixture(t, &f, prompt == "consent login")
			oidcCode(t, f, service, "prior-reusable-consent")
			before := consentPromptState(t, f)
			verifier := oauth2.GenerateVerifier()
			request := consentPromptRequest(f, verifier)
			request.Request.Prompt = prompt
			pending, err := service.Authorize(f.ctx, request)
			if err != nil || pending.Outcome != oauth.FreshAuthenticationRequired || pending.Request.Prompt != prompt || pending.Code != (oauth.Token{}) || pending.RedirectURI != "" {
				t.Fatal("combined prompt did not require fresh authentication and original consent", err)
			}
			if consentPromptState(t, f) != before {
				t.Fatal("combined request renewed reusable consent or issued a code")
			}
			wire, err := pending.Continuation.Reveal()
			if err != nil {
				t.Fatal(err)
			}
			complete := oauth.ContinueRequest{TenantID: f.tenant, Session: f.browser, CSRF: f.csrf, ClientID: request.Request.ClientID, Continuation: wire, Origin: f.oauth.Protocol.Issuer.String(), Network: "192.0.2.1", Approve: true}
			if out, err := service.Continue(f.ctx, complete); !errors.Is(err, oauth.ErrLoginRequired) || out.Code != (oauth.Token{}) {
				t.Fatal("old authentication approved combined prompt", err)
			}
			complete.Session, complete.CSRF = f.signInAgain()
			authenticatedAt := authenticationAt(t, f, complete.Session)
			invalid := complete
			invalid.CSRF, _ = session.NewCSRFToken()
			if out, err := service.Continue(f.ctx, invalid); err == nil || out.Code != (oauth.Token{}) || consentPromptState(t, f) != before {
				t.Fatal("fresh authentication replaced protected consent", err)
			}
			approved, err := service.Continue(f.ctx, complete)
			if err != nil || approved.Outcome != oauth.AuthorizationRedirect || approved.Request.Prompt != prompt || approved.ExpiresAt.After(pending.ExpiresAt) {
				t.Fatal("combined original continuation did not issue one bounded code", err)
			}
			after := consentPromptState(t, f)
			if after.approvals != before.approvals+1 || after.codes != before.codes+1 || after.tokens != before.tokens {
				t.Fatal("combined prompt did not commit exactly one explicit approval/code")
			}
			if out, err := service.Continue(f.ctx, complete); err == nil || out.Code != (oauth.Token{}) {
				t.Fatal("combined continuation replay disclosed a second code", err)
			}
			verifyOriginalAuthenticationOutcome(t, f, service, child, request.Request, approved, verifier, authenticatedAt, "")
		})
	}
}

func TestNativeOIDCLoginConsentDenialDoesNotReusePriorApproval(t *testing.T) {
	f := passwordFixture(t)
	service, _, _ := consentPromptFixture(t, &f, false)
	oidcCode(t, f, service, "prior-combined-denial")
	before := consentPromptState(t, f)
	request := consentPromptRequest(f, oauth2.GenerateVerifier())
	request.Request.Prompt = "login consent"
	pending, err := service.Authorize(f.ctx, request)
	if err != nil || pending.Outcome != oauth.FreshAuthenticationRequired {
		t.Fatal("combined denial did not preserve original interaction", err)
	}
	wire, err := pending.Continuation.Reveal()
	if err != nil {
		t.Fatal(err)
	}
	deny := oauth.ContinueRequest{TenantID: f.tenant, Session: f.browser, CSRF: f.csrf, ClientID: request.Request.ClientID, Continuation: wire, Origin: f.oauth.Protocol.Issuer.String(), Network: "192.0.2.1", Approve: false}
	out, err := service.Continue(f.ctx, deny)
	if err != nil || out.Outcome != oauth.AuthorizationDenied || out.Code != (oauth.Token{}) || out.Continuation != (oauth.Token{}) || consentPromptState(t, f) != before {
		t.Fatal("combined denial changed consent or released credentials", err)
	}
	deny.Approve = true
	if out, err := service.Continue(f.ctx, deny); err == nil || out.Code != (oauth.Token{}) {
		t.Fatal("denied combined continuation later approved", err)
	}
}
