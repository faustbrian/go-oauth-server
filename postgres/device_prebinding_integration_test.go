//go:build integration && oauthflow

package oauthpostgres_test

import (
	"errors"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	oauth "github.com/faustbrian/go-oauth-server"
	device "github.com/faustbrian/go-oauth-server/device"
)

func TestNativeDeviceSubjectPrebindingNeedsSameCurrentSubjectAndExplicitConsent(t *testing.T) {
	f := passwordFixture(t)
	d, core := nativeDeviceFixture(t, &f)
	source, err := core.DeviceSessionSource(f.ctx, oauth.DeviceSessionSourceRequest{TenantID: f.tenant, Session: f.browser})
	if err != nil {
		t.Fatal("genuine issuing subject unavailable", err)
	}
	subject, err := source.Session.Session.Bindings()
	if err != nil {
		t.Fatal(err)
	}
	issued, err := d.AuthorizeForSession(f.ctx, device.DeviceRequest{ClientID: "public-web", Scopes: []string{"identity:read"}, Network: "192.0.2.1"}, f.browser)
	if err != nil || issued.Completion.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("genuine authenticated subject could not issue pending device request", err)
	}
	wire, err := issued.DeviceCode.Reveal()
	if err != nil {
		t.Fatal("fresh committed device custody unavailable", err)
	}
	var pending, grants, consents int
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT (SELECT count(*) FROM oauth_store.devices WHERE state='pending'),(SELECT count(*) FROM oauth_store.grants),(SELECT count(*) FROM oauth_store.consents)`).Scan(&pending, &grants, &consents); err != nil || pending != 1 || grants != 0 || consents != 0 {
		t.Fatal("subject prebinding approved or created consent at issuance", err)
	}
	poll := device.TokenExchange{ClientID: "public-web", DeviceCode: wire, Network: "192.0.2.1"}
	devicePollDue(t, f)
	if out, err := d.Poll(f.ctx, poll); !errors.Is(err, device.ErrAuthorizationPending) || out.Interval != 5*time.Second || out.Tokens.CommandID != "" {
		t.Fatal("subject prebinding bypassed pending protocol state", err)
	}
	verification := device.Verification{Session: f.browser, UserCode: issued.UserCode, Network: "192.0.2.1"}
	if prompt, err := d.Inspect(f.ctx, verification); err != nil || prompt.UserCode != issued.UserCode || prompt.ClientID != "public-web" {
		t.Fatal("same current subject could not inspect original request", err)
	}
	other, otherCSRF := f.anotherUser()
	otherVerification := device.Verification{Session: other, UserCode: issued.UserCode, Network: "192.0.2.2"}
	if _, err := d.Inspect(f.ctx, otherVerification); !errors.Is(err, device.ErrAccessDenied) {
		t.Fatal("different genuine subject inspected prebound request", err)
	}
	if out, err := d.Approve(f.ctx, device.Approval{Verification: otherVerification, Origin: f.oauth.Protocol.Issuer.String(), CSRF: otherCSRF, ConfirmedUserCode: issued.UserCode}); !errors.Is(err, device.ErrAccessDenied) || out.Outcome == identity.CommitOutcomeCommitted {
		t.Fatal("different genuine subject approved prebound request", err)
	}
	currentBrowser, currentCSRF := f.signInAgain()
	currentVerification := device.Verification{Session: currentBrowser, UserCode: issued.UserCode, Network: "192.0.2.1"}
	approved, err := d.Approve(f.ctx, device.Approval{Verification: currentVerification, Origin: f.oauth.Protocol.Issuer.String(), CSRF: currentCSRF, ConfirmedUserCode: issued.UserCode})
	if err != nil || approved.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("same current subject could not explicitly approve with existing consent owner", err)
	}
	var grantedSubject string
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT user_id FROM oauth_store.grants WHERE grant_id=$1`, string(issued.Completion.CommandID)).Scan(&grantedSubject); err != nil || grantedSubject != string(subject.UserID) {
		t.Fatal("approval changed the actual prebound subject", err)
	}
	for _, recovery := range []device.Recovery{
		{OperationID: "identity.oauth-server.device-authorize", CommandID: issued.Completion.CommandID, ClientID: "public-web"},
		{OperationID: "identity.oauth-server.device-approve", CommandID: approved.CommandID, Session: currentBrowser, UserCode: issued.UserCode},
	} {
		for range 2 {
			out, err := d.Recover(f.ctx, recovery)
			if err != nil || out.Outcome != identity.CommitOutcomeCommitted || out.CommandID != recovery.CommandID || !out.Replayed {
				t.Fatal("exact original-command recovery changed committed outcome", err)
			}
		}
	}
	devicePollDue(t, f)
	success, err := d.Poll(f.ctx, poll)
	if err != nil || success.Tokens.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("approved same-subject request did not produce its sole token result", err)
	}
	if _, err := success.Tokens.AccessToken.Reveal(); err != nil {
		t.Fatal("fresh sole winner had no access custody", err)
	}
	if _, err := d.Poll(f.ctx, poll); !errors.Is(err, device.ErrAccessDenied) {
		t.Fatal("consumed prebound device request was reusable", err)
	}
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT (SELECT count(*) FROM oauth_store.grants),(SELECT count(*) FROM oauth_store.consents)`).Scan(&grants, &consents); err != nil || grants != 1 || consents != 1 {
		t.Fatal("recovery or polling duplicated consent or grant", err)
	}
}

func TestNativeDeviceSubjectPrebindingRequiresCurrentIssuingAndApprovingSession(t *testing.T) {
	f := passwordFixture(t)
	d, _ := nativeDeviceFixture(t, &f)
	request := device.DeviceRequest{ClientID: "public-web", Scopes: []string{"identity:read"}, Network: "192.0.2.1"}
	issued, err := d.AuthorizeForSession(f.ctx, request, f.browser)
	if err != nil {
		t.Fatal("current genuine subject could not issue pending request", err)
	}
	f.signOut()
	if out, err := d.AuthorizeForSession(f.ctx, request, f.browser); !errors.Is(err, device.ErrAccessDenied) || out.Completion.Outcome == identity.CommitOutcomeCommitted {
		t.Fatal("withdrawn browser session issued another prebound request", err)
	}
	verification := device.Verification{Session: f.browser, UserCode: issued.UserCode, Network: "192.0.2.1"}
	if _, err := d.Inspect(f.ctx, verification); !errors.Is(err, device.ErrAccessDenied) {
		t.Fatal("withdrawn browser session inspected prebound request", err)
	}
	if out, err := d.Approve(f.ctx, device.Approval{Verification: verification, Origin: f.oauth.Protocol.Issuer.String(), CSRF: f.csrf, ConfirmedUserCode: issued.UserCode}); !errors.Is(err, device.ErrAccessDenied) || out.Outcome == identity.CommitOutcomeCommitted {
		t.Fatal("withdrawn browser session approved prebound request", err)
	}
	var pending, grants, consents int
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT (SELECT count(*) FROM oauth_store.devices WHERE state='pending'),(SELECT count(*) FROM oauth_store.grants),(SELECT count(*) FROM oauth_store.consents)`).Scan(&pending, &grants, &consents); err != nil || pending != 1 || grants != 0 || consents != 0 {
		t.Fatal("withdrawn session retained new protected effects", err)
	}
}

func TestNativeDeviceSubjectPrebindingPendingPollRevalidatesOriginalHumanAuthority(t *testing.T) {
	f := passwordFixtureWithChange(t, true)
	d, _ := nativeDeviceFixture(t, &f)
	issued, err := d.AuthorizeForSession(f.ctx, device.DeviceRequest{ClientID: "public-web", Scopes: []string{"identity:read"}, Network: "192.0.2.1"}, f.browser)
	if err != nil {
		t.Fatal("current genuine subject could not issue pending request", err)
	}
	wire, err := issued.DeviceCode.Reveal()
	if err != nil {
		t.Fatal(err)
	}
	f.changePassword()
	devicePollDue(t, f)
	if out, err := d.Poll(f.ctx, device.TokenExchange{ClientID: "public-web", DeviceCode: wire, Network: "192.0.2.1"}); !errors.Is(err, device.ErrAccessDenied) || out.Tokens.CommandID != "" {
		t.Fatal("pending prebound polling ignored actual original credential withdrawal", err)
	}
}

func TestNativeDeviceSubjectPrebindingDoesNotChangePlainPublicOrBasicIssuance(t *testing.T) {
	f := passwordFixture(t)
	client, _, basic := addConfiguredConfidentialClient(t, &f)
	f.oauth.Protocol.Clients[len(f.oauth.Protocol.Clients)-1].DeviceAuthorization = true
	d, _ := nativeDeviceFixture(t, &f)
	for _, request := range []device.DeviceRequest{
		{ClientID: "public-web", Scopes: []string{"identity:read"}, Network: "192.0.2.1"},
		{ClientID: client.ID, ClientAuthentication: basic, Scopes: []string{"identity:read"}, Network: "192.0.2.2"},
	} {
		issued, err := d.Authorize(f.ctx, request)
		if err != nil || issued.Completion.Outcome != identity.CommitOutcomeCommitted {
			t.Fatal("ordinary public/Basic issuance changed without prebinding selection", err)
		}
		if _, err := issued.DeviceCode.Reveal(); err != nil {
			t.Fatal("ordinary public/Basic fresh credential custody changed", err)
		}
	}
	var pending, grants, consents int
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT (SELECT count(*) FROM oauth_store.devices WHERE state='pending'),(SELECT count(*) FROM oauth_store.grants),(SELECT count(*) FROM oauth_store.consents)`).Scan(&pending, &grants, &consents); err != nil || pending != 2 || grants != 0 || consents != 0 {
		t.Fatal("ordinary public/Basic issuance gained human authority", err)
	}
}
