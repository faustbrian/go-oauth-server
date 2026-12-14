//go:build integration && oauthflow

package oauthpostgres_test

import (
	"bytes"
	"sync/atomic"
	"testing"

	identity "github.com/faustbrian/go-identity"
	device "github.com/faustbrian/go-oauth-server/device"
)

func TestNativeDeviceSubjectPrebindingFinalIssuingSessionReadDeadlineCannotCommitAfterOwnerWaits(t *testing.T) {
	var inserted atomic.Bool
	var finalReads atomic.Uint32
	clock := &deviceReadClock{}
	fault := &oauthCommitFault{beforeWrite: func(wire []byte) {
		if bytes.Contains(wire, []byte(`INSERT INTO "oauth_store".devices`)) {
			inserted.Store(true)
		}
		// Reuse the native approval regression's actual final-commit fence:
		// provisional apply checks first, then the coordinator checks again.
		if inserted.Load() && bytes.Contains(wire, []byte(`FROM "oauth_store".devices WHERE device_id=`)) && finalReads.Add(1) == 2 {
			clock.drift.Store(true)
		}
	}}
	f := passwordFixture(t, fault)
	f.oauth.Protocol.Clock = clock
	d, _ := nativeDeviceFixture(t, &f)
	out, err := d.AuthorizeForSession(f.ctx, device.DeviceRequest{ClientID: "public-web", Scopes: []string{"identity:read"}, Network: "192.0.2.1"}, f.browser)
	if !clock.drift.Load() {
		t.Fatal("test did not cross the original issuing-session deadline at the final native fence")
	}
	if err == nil || out.Completion.Outcome != identity.CommitOutcomeNotCommitted {
		t.Error("expired original issuing-session observation committed a device request")
	}
	var devices, grants, consents int
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT (SELECT count(*) FROM oauth_store.devices),(SELECT count(*) FROM oauth_store.grants),(SELECT count(*) FROM oauth_store.consents)`).Scan(&devices, &grants, &consents); err != nil {
		t.Fatal(err)
	}
	if devices != 0 || grants != 0 || consents != 0 {
		t.Fatal("expired original issuing-session observation retained protected effects")
	}
}

func TestNativeDeviceSubjectPrebindingFinalIssuingSessionReadDeadlineCannotCommitAfterTerminalExpirySample(t *testing.T) {
	var inserted atomic.Bool
	var finalReads atomic.Uint32
	var terminalSamples atomic.Uint32
	clock := &deviceReadClock{}
	fault := &oauthCommitFault{beforeWrite: func(wire []byte) {
		if bytes.Contains(wire, []byte(`INSERT INTO "oauth_store".devices`)) {
			inserted.Store(true)
		}
		if inserted.Load() && bytes.Contains(wire, []byte(`FROM "oauth_store".devices WHERE device_id=`)) {
			finalReads.Add(1)
		}
		// After the coordinator's last row read, checkDevice samples first;
		// checkArtifactExpiry samples again at the terminal authority guard.
		if finalReads.Load() == 2 && bytes.Contains(wire, []byte(`SELECT clock_timestamp()`)) && terminalSamples.Add(1) == 2 {
			clock.drift.Store(true)
		}
	}}
	f := passwordFixture(t, fault)
	f.oauth.Protocol.Clock = clock
	d, _ := nativeDeviceFixture(t, &f)
	out, err := d.AuthorizeForSession(f.ctx, device.DeviceRequest{ClientID: "public-web", Scopes: []string{"identity:read"}, Network: "192.0.2.1"}, f.browser)
	if !clock.drift.Load() {
		t.Fatal("test did not cross the original issuing-session deadline at the terminal expiry sample")
	}
	if err == nil || out.Completion.Outcome != identity.CommitOutcomeNotCommitted {
		t.Error("expired original issuing-session observation committed after the terminal expiry sample")
	}
	var devices, grants, consents int
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT (SELECT count(*) FROM oauth_store.devices),(SELECT count(*) FROM oauth_store.grants),(SELECT count(*) FROM oauth_store.consents)`).Scan(&devices, &grants, &consents); err != nil {
		t.Fatal(err)
	}
	if devices != 0 || grants != 0 || consents != 0 {
		t.Fatal("terminally expired original issuing-session observation retained protected effects")
	}
}
