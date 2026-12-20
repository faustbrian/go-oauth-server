package oauthpostgres

import (
	"context"
	"math"
	"slices"
	"strconv"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	oauth "github.com/faustbrian/go-oauth-server"
)

// ExecuteConsentIssuance selects an existing active consent from this native
// subject/client/scope request. The optional profile supports the ordinary
// non-expiring consent history; expiring OIDC reuse is a separate selection.
// No caller-supplied consent selector or fallback may establish the binding.
func (b *DeviceBridge) ExecuteConsentIssuance(ctx context.Context, in DeviceIssuanceInvocation) (oauth.DeviceResult, error) {
	if b == nil || b.store == nil || in.Subject == nil || in.Subject.Consent != nil || in.Session == nil || in.Invocation.Mutation.Action != oauth.DeviceIssue || b.store.config.ConsentReuseTTL != 0 {
		return oauth.DeviceResult{}, oauth.ErrAccessDenied
	}
	r := in.Invocation.Mutation.After
	g := grantRecord{Tenant: r.Tenant, User: in.Subject.User, ClientID: r.ClientID, ClientVersion: r.Details.ClientVersion, ClientFingerprint: r.Details.ClientFingerprint, Scopes: r.Details.Scopes}
	current, err := b.store.prepareManagedConsent(ctx, g)
	if err != nil {
		return oauth.DeviceResult{}, err
	}
	if current.Created || current.State != "active" {
		return oauth.DeviceResult{}, oauth.ErrAccessDenied
	}
	binding := DeviceIssuanceConsent{ID: current.ID, Version: current.BeforeVersion, Generation: current.Generation}
	if err := b.store.inspectDeviceConsent(ctx, g, binding, false); err != nil {
		return oauth.DeviceResult{}, err
	}
	subject := *in.Subject
	subject.Source = slices.Clone(subject.Source)
	subject.Consent = &binding
	in.Subject = &subject
	return b.ExecuteIssuance(ctx, in)
}

func deviceConsentBoundToGrant(c consentRecord, g grantRecord, binding DeviceIssuanceConsent, approved bool) bool {
	if binding.ID == "" || binding.Version == 0 || binding.Version >= math.MaxUint64-1 || binding.Generation == 0 {
		return false
	}
	wantVersion := binding.Version
	if approved {
		wantVersion++
	}
	return c.ID == binding.ID && c.Version == wantVersion && c.Generation == binding.Generation && c.State == "active" && c.Tenant == g.Tenant && c.User == g.User && c.ClientID == g.ClientID && c.ClientVersion == g.ClientVersion && c.Fingerprint == g.ClientFingerprint && slices.Equal(c.Scopes, g.Scopes)
}

func (s *Store) inspectDeviceConsent(ctx context.Context, g grantRecord, binding DeviceIssuanceConsent, approved bool) error {
	if s.config.ConsentReuseTTL != 0 {
		return oauth.ErrAccessDenied
	}
	current, err := s.readConsent(ctx, g.Tenant, g.User, binding.ID)
	if err != nil {
		return err
	}
	if !deviceConsentBoundToGrant(current, g, binding, approved) {
		return oauth.ErrAccessDenied
	}
	return nil
}

// Consent locks precede device and grant locks, matching the existing owner's
// withdrawal ordering. The original pending epoch cannot become reusable after
// withdrawal or another approval; only this device's approval advances it once.
func (p *phase) checkDeviceConsent(ctx context.Context, w kernel.Work, final bool) error {
	m := p.input.Device
	if m.Issuance == nil || m.Issuance.Consent == nil {
		return nil
	}
	if p.store.config.ConsentReuseTTL != 0 {
		return identity.ForbiddenError{}
	}
	g, binding := p.input.Grant, *m.Issuance.Consent
	rows, err := w.Query(ctx, `SELECT consent_id,version::text,generation::text,state,client_version::text,client_fingerprint,scopes FROM `+p.store.schema+`.consents WHERE tenant_id=$1 AND user_id=$2 AND client_id=$3 FOR UPDATE`, string(g.Tenant), string(g.User), g.ClientID)
	if err != nil {
		return err
	}
	defer rows.Close()
	if !rows.Next() {
		if rows.Err() != nil {
			return rows.Err()
		}
		return identity.ForbiddenError{}
	}
	current := consentRecord{Tenant: g.Tenant, User: g.User, ClientID: g.ClientID}
	var version, generation, clientVersion string
	var fingerprint, scopes []byte
	if rows.Scan(&current.ID, &version, &generation, &current.State, &clientVersion, &fingerprint, &scopes) != nil || rows.Next() || rows.Err() != nil {
		return identity.UnavailableError{}
	}
	current.Version, err = strconv.ParseUint(version, 10, 64)
	if err != nil {
		return identity.UnavailableError{}
	}
	current.Generation, err = strconv.ParseUint(generation, 10, 64)
	if err != nil {
		return identity.UnavailableError{}
	}
	current.ClientVersion, err = strconv.ParseUint(clientVersion, 10, 64)
	if err != nil || len(fingerprint) != 32 || decodeJSON(scopes, &current.Scopes) != nil {
		return identity.UnavailableError{}
	}
	copy(current.Fingerprint[:], fingerprint)
	approved := m.Before.Details.Grant != nil || final && p.applied && m.Action == oauth.DeviceApprove
	if !deviceConsentBoundToGrant(current, g, binding, approved) {
		return identity.ForbiddenError{}
	}
	if m.Action == oauth.DeviceApprove && (p.input.Consent.Created || p.input.Consent.ID != binding.ID || p.input.Consent.BeforeVersion != binding.Version || p.input.Consent.Generation != binding.Generation) {
		return identity.ForbiddenError{}
	}
	return nil
}
