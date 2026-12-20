//go:build integration && oauthflow

package oauthpostgres_test

import (
	"context"
	"errors"
	"reflect"
	"testing"

	identity "github.com/faustbrian/go-identity"
	oauth "github.com/faustbrian/go-oauth-server"
	"github.com/faustbrian/go-oauth-server/device"
	oauthpg "github.com/faustbrian/go-oauth-server/postgres"
	devicepg "github.com/faustbrian/go-oauth-server/postgres/device"
)

// Only generated user-code custody is forced to collide. All authentication,
// consent selection, uniqueness locks, rollback and retry admission are native.
type deviceCollisionConsumer struct {
	*devicepg.Store
	t               *testing.T
	collisionCode   string
	secondCollision bool
	afterCollision  func()
	calls           int
	original        oauth.DeviceExecution
	session         oauth.DeviceSessionProjection
}

func (s *deviceCollisionConsumer) ExecuteDeviceForConsent(ctx context.Context, e oauth.DeviceExecution, session oauth.DeviceSessionProjection) (oauth.DeviceResult, error) {
	s.calls++
	if s.calls == 1 {
		s.original, s.session = e, session
	} else {
		if s.calls != 2 || e.GeneratedUserCode == s.original.GeneratedUserCode || e.GeneratedDeviceCode == s.original.GeneratedDeviceCode || e.ExpectedIssuanceBinding == ([32]byte{}) || !reflect.DeepEqual(e.Client, s.original.Client) || !reflect.DeepEqual(session, s.session) || e.Policy != s.original.Policy || e.Network != s.original.Network {
			s.t.Fatal("collision retry changed original custody or exceeded its one retry")
		}
	}
	if s.calls == 1 || s.secondCollision {
		e.GeneratedUserCode = s.collisionCode
	}
	out, err := s.Store.ExecuteDeviceForConsent(ctx, e, session)
	if s.calls == 1 {
		var collision interface{ DeviceCodeCollisionBinding() [32]byte }
		if !errors.As(err, &collision) || collision.DeviceCodeCollisionBinding() == ([32]byte{}) || out.Completion.Outcome != identity.CommitOutcomeNotCommitted || out.Completion.Replayed {
			s.t.Fatalf("actual native duplicate did not prove fresh noncommit: outcome=%v replayed=%v collision=%v error=%v", out.Completion.Outcome, out.Completion.Replayed, errors.As(err, &collision), err)
		}
		if s.afterCollision != nil {
			s.afterCollision()
		}
	}
	return out, err
}

func TestNativeDeviceCollisionRegenerationPreservesBindingAndDeniesChangedConsent(t *testing.T) {
	f := passwordFixture(t)
	var config devicepg.Config
	d, core := nativeDeviceFixture(t, &f, func(c *devicepg.Config) { config = *c })
	initial, _ := issueNativeDevice(t, f, d)
	approve := func(issued device.Authorization) {
		t.Helper()
		out, err := d.Approve(f.ctx, device.Approval{Verification: device.Verification{Session: f.browser, UserCode: issued.UserCode, Network: "192.0.2.1"}, CSRF: f.csrf, Origin: f.oauth.Protocol.Issuer.String(), ConfirmedUserCode: issued.UserCode})
		if err != nil || out.Outcome != identity.CommitOutcomeCommitted {
			t.Fatal("genuine device approval failed", err)
		}
	}
	approve(initial)
	store, err := oauthpg.NewStore(f.pool, f.oauth, f.keys)
	if err != nil {
		t.Fatal(err)
	}
	native, err := devicepg.NewStore(store, config)
	if err != nil {
		t.Fatal(err)
	}
	request := device.DeviceRequest{ClientID: "public-web", Scopes: []string{"identity:read"}, Network: "192.0.2.1"}
	consentVersion := func() (string, uint64) {
		t.Helper()
		page, err := core.ConsentList(f.ctx, oauth.ConsentListRequest{Consent: ownConsentCommand(t, f, oauth.ConsentEnumerate, "", 0)})
		if err != nil || len(page.Page.Items()) != 1 {
			t.Fatal("current native consent missing", err)
		}
		c := page.Page.Items()[0]
		return c.ID(), c.Version()
	}
	consentID, version := consentVersion()
	consumer := &deviceCollisionConsumer{Store: native, t: t, collisionCode: initial.UserCode}
	selected, err := device.NewService(core, config.Policy, consumer)
	if err != nil {
		t.Fatal(err)
	}
	issued, err := selected.AuthorizeForConsent(f.ctx, request, f.browser)
	if err != nil || consumer.calls != 2 || issued.Completion.Outcome != identity.CommitOutcomeCommitted || issued.UserCode == initial.UserCode {
		t.Fatal("one native collision did not regenerate before reveal", err)
	}
	var wire []byte
	var tenant, client, state string
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT tenant_id,client_id,state,details FROM oauth_store.devices WHERE device_id=$1`, string(issued.Completion.CommandID)).Scan(&tenant, &client, &state, &wire); err != nil {
		t.Fatal(err)
	}
	details, subject, err := oauthpg.DecodeDeviceIssuanceDetails(wire)
	clear(wire)
	bindings, _ := consumer.session.Session.Session.Bindings()
	if err != nil || subject == nil || subject.User != bindings.UserID || subject.Consent == nil || subject.Consent.ID != consentID || subject.Consent.Version != version || tenant != string(f.tenant) || client != request.ClientID || state != "pending" || details.Grant != nil || !reflect.DeepEqual(details.Scopes, request.Scopes) {
		t.Fatal("regeneration changed the original native binding", err)
	}
	code, err := issued.DeviceCode.Reveal()
	if err != nil {
		t.Fatal(err)
	}
	poll := device.TokenExchange{ClientID: request.ClientID, DeviceCode: code, Network: request.Network}
	devicePollDue(t, f)
	if out, err := selected.Poll(f.ctx, poll); !errors.Is(err, device.ErrAuthorizationPending) || out.Tokens.CommandID != "" {
		t.Fatal("regeneration bypassed explicit approval", err)
	}
	approve(issued)
	devicePollDue(t, f)
	if out, err := selected.Poll(f.ctx, poll); err != nil || out.Tokens.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("regenerated device failed actual token consumption", err)
	}
	if _, err := selected.Poll(f.ctx, poll); !errors.Is(err, device.ErrAccessDenied) {
		t.Fatal("regenerated device was not one-use", err)
	}

	for _, changedConsent := range []bool{false, true} {
		var callback func()
		if changedConsent {
			pending, _ := issueNativeDevice(t, f, d)
			_, before := consentVersion()
			callback = func() {
				approve(pending)
				_, after := consentVersion()
				if after == before {
					t.Fatal("test did not change actual consent revision between attempts")
				}
			}
		}
		var before int
		if err := f.pool.Raw().QueryRow(f.ctx, `SELECT count(*) FROM oauth_store.devices`).Scan(&before); err != nil {
			t.Fatal(err)
		}
		consumer = &deviceCollisionConsumer{Store: native, t: t, collisionCode: initial.UserCode, secondCollision: !changedConsent, afterCollision: callback}
		selected, err = device.NewService(core, config.Policy, consumer)
		if err != nil {
			t.Fatal(err)
		}
		denied, err := selected.AuthorizeForConsent(f.ctx, request, f.browser)
		want := device.ErrUnavailable
		if changedConsent {
			want = device.ErrAccessDenied
		}
		if !errors.Is(err, want) || consumer.calls != 2 || denied.UserCode != "" || denied.Completion.Outcome == identity.CommitOutcomeCommitted {
			t.Fatal("collision retry failed closed binding or attempt limit", err)
		}
		var after int
		if err := f.pool.Raw().QueryRow(f.ctx, `SELECT count(*) FROM oauth_store.devices`).Scan(&after); err != nil || after != before {
			t.Fatal("denied collision retry created replacement authority", err)
		}
	}
}
