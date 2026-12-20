//go:build integration && oauthflow

package oauthpostgres_test

import (
	"errors"
	"testing"

	identity "github.com/faustbrian/go-identity"
	oauth "github.com/faustbrian/go-oauth-server"
	"github.com/faustbrian/go-oauth-server/device"
	oauthpg "github.com/faustbrian/go-oauth-server/postgres"
)

func TestNativeDeviceConsentPrebindingReusesExactCurrentConsentAndDeniesWithdrawal(t *testing.T) {
	f := passwordFixture(t)
	d, core := nativeDeviceFixture(t, &f)
	source, err := core.DeviceSessionSource(f.ctx, oauth.DeviceSessionSourceRequest{TenantID: f.tenant, Session: f.browser})
	if err != nil {
		t.Fatal(err)
	}
	originalSubject, err := source.Session.Session.Bindings()
	if err != nil {
		t.Fatal(err)
	}
	request := device.DeviceRequest{ClientID: "public-web", Scopes: []string{"identity:read"}, Network: "192.0.2.1"}
	if out, err := d.AuthorizeForConsent(f.ctx, request, f.browser); !errors.Is(err, device.ErrAccessDenied) || out.Completion.Outcome == identity.CommitOutcomeCommitted {
		t.Fatal("missing consent silently fell back to subject-only or unbound issuance", err)
	}

	initial, _ := issueNativeDevice(t, f, d)
	approve := func(issued device.Authorization) {
		t.Helper()
		out, err := d.Approve(f.ctx, device.Approval{Verification: device.Verification{Session: f.browser, UserCode: issued.UserCode, Network: "192.0.2.1"}, CSRF: f.csrf, Origin: f.oauth.Protocol.Issuer.String(), ConfirmedUserCode: issued.UserCode})
		if err != nil || out.Outcome != identity.CommitOutcomeCommitted {
			t.Fatal("explicit same-subject device approval failed", err)
		}
	}
	approve(initial)
	page, err := core.ConsentList(f.ctx, oauth.ConsentListRequest{Consent: ownConsentCommand(t, f, oauth.ConsentEnumerate, "", 0)})
	if err != nil || len(page.Page.Items()) != 1 {
		t.Fatal("genuine device approval did not establish the original native consent", err)
	}
	consent := page.Page.Items()[0]
	issued, err := d.AuthorizeForConsent(f.ctx, request, f.browser)
	if err != nil || issued.Completion.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("exact existing consent could not issue a pending bound request", err)
	}
	var detailsWire []byte
	var state, tenant, client string
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT state,tenant_id,client_id,details FROM oauth_store.devices WHERE device_id=$1`, string(issued.Completion.CommandID)).Scan(&state, &tenant, &client, &detailsWire); err != nil {
		t.Fatal(err)
	}
	details, subject, err := oauthpg.DecodeDeviceIssuanceDetails(detailsWire)
	clear(detailsWire)
	if err != nil || subject == nil || subject.User != originalSubject.UserID || subject.Consent == nil || subject.Consent.ID != consent.ID() || subject.Consent.Version != consent.Version() || subject.Consent.Generation == 0 {
		t.Fatal("native issuance did not bind the exact current consent", err)
	}
	if state != "pending" || tenant != string(f.tenant) || client != request.ClientID || details.Grant != nil || len(details.Scopes) != 1 || details.Scopes[0] != "identity:read" {
		t.Fatal("consent prebinding changed the original request or silently approved it")
	}
	other, otherCSRF := f.anotherUser()
	if out, err := d.AuthorizeForConsent(f.ctx, request, other); !errors.Is(err, device.ErrAccessDenied) || out.Completion.Outcome == identity.CommitOutcomeCommitted {
		t.Fatal("another subject borrowed the existing subject's consent", err)
	}
	if out, err := d.Approve(f.ctx, device.Approval{Verification: device.Verification{Session: other, UserCode: issued.UserCode, Network: "192.0.2.2"}, CSRF: otherCSRF, Origin: f.oauth.Protocol.Issuer.String(), ConfirmedUserCode: issued.UserCode}); !errors.Is(err, device.ErrAccessDenied) || out.Outcome == identity.CommitOutcomeCommitted {
		t.Fatal("another subject approved the consent-bound request", err)
	}
	code, err := issued.DeviceCode.Reveal()
	if err != nil {
		t.Fatal(err)
	}
	poll := device.TokenExchange{ClientID: request.ClientID, DeviceCode: code, Network: request.Network}
	devicePollDue(t, f)
	if out, err := d.Poll(f.ctx, poll); !errors.Is(err, device.ErrAuthorizationPending) || out.Tokens.CommandID != "" {
		t.Fatal("prebound consent bypassed explicit approval", err)
	}
	approve(issued)
	var consentID string
	var generation uint64
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT consent_id,consent_generation FROM oauth_store.grants WHERE grant_id=$1`, string(issued.Completion.CommandID)).Scan(&consentID, &generation); err != nil || consentID != subject.Consent.ID || generation != subject.Consent.Generation {
		t.Fatal("approval replaced the original prebound consent generation", err)
	}
	devicePollDue(t, f)
	if out, err := d.Poll(f.ctx, poll); err != nil || out.Tokens.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("explicitly approved consent-bound device did not issue tokens", err)
	}
	if _, err := d.Poll(f.ctx, poll); !errors.Is(err, device.ErrAccessDenied) {
		t.Fatal("consent-bound device was not one-use", err)
	}

	withdrawn, err := d.AuthorizeForConsent(f.ctx, request, f.browser)
	if err != nil {
		t.Fatal(err)
	}
	page, err = core.ConsentList(f.ctx, oauth.ConsentListRequest{Consent: ownConsentCommand(t, f, oauth.ConsentEnumerate, "", 0)})
	if err != nil || len(page.Page.Items()) != 1 {
		t.Fatal(err)
	}
	current := page.Page.Items()[0]
	if out, err := core.ConsentDelete(f.ctx, oauth.ConsentDeleteRequest{Consent: ownConsentCommand(t, f, oauth.ConsentRemove, current.ID(), current.Version())}); err != nil || !out.Deleted {
		t.Fatal("withdraw original consent", err)
	}
	verification := device.Verification{Session: f.browser, UserCode: withdrawn.UserCode, Network: request.Network}
	if _, err := d.Inspect(f.ctx, verification); !errors.Is(err, device.ErrAccessDenied) {
		t.Fatal("withdrawn prebound consent remained inspectable", err)
	}
	if out, err := d.Approve(f.ctx, device.Approval{Verification: verification, CSRF: f.csrf, Origin: f.oauth.Protocol.Issuer.String(), ConfirmedUserCode: withdrawn.UserCode}); !errors.Is(err, device.ErrAccessDenied) || out.Outcome == identity.CommitOutcomeCommitted {
		t.Fatal("withdrawn prebound consent was replaced during approval", err)
	}
	code, err = withdrawn.DeviceCode.Reveal()
	if err != nil {
		t.Fatal(err)
	}
	devicePollDue(t, f)
	if out, err := d.Poll(f.ctx, device.TokenExchange{ClientID: request.ClientID, DeviceCode: code, Network: request.Network}); !errors.Is(err, device.ErrAccessDenied) || out.Tokens.CommandID != "" {
		t.Fatal("withdrawn prebound consent remained pollable", err)
	}
	if out, err := d.AuthorizeForConsent(f.ctx, request, f.browser); !errors.Is(err, device.ErrAccessDenied) || out.Completion.Outcome == identity.CommitOutcomeCommitted {
		t.Fatal("revoked consent silently became another issuance profile", err)
	}
}
