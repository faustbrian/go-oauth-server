package devicepostgres

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	oauth "github.com/faustbrian/go-oauth-server"
	postgres "github.com/faustbrian/go-oauth-server/postgres"
	rate "github.com/faustbrian/go-rate-limit/v2"
	"github.com/jackc/pgx/v5"
)

func (d *Store) bounded(ctx context.Context) (context.Context, context.CancelFunc, error) {
	if d == nil || d.core == nil || ctx == nil {
		return nil, nil, oauth.ErrInvalidRequest
	}
	return d.core.Bound(ctx)
}
func (d *Store) digest(key oauth.TokenDigestKey, wire, client string, user bool) (oauth.TokenDigest, error) {
	return oauth.DeviceLookupDigest(key, oauth.DeviceDigestScope{Issuer: d.env.Issuer, Environment: d.env.Environment, TenantID: d.config.Policy.TenantID, VerificationURI: d.config.Policy.VerificationURI, TokenEndpoint: d.config.Policy.TokenEndpoint, ClientID: client, UserCode: user}, wire)
}
func (d *Store) admitRate(ctx context.Context, network string, poll bool) error {
	if !postgres.DeviceText(network, 128) {
		return oauth.ErrInvalidRequest
	}
	policy := d.lookupPolicy
	purpose := "lookup"
	if poll {
		policy = d.pollPolicy
		purpose = "poll"
	}
	// Tenant, issuer/environment and trusted network are all separated by the
	// existing keyed caller-intent owner before the public rate-key projection.
	digest := d.core.RateDigest(purpose, network)
	key, err := rate.NewKey(rate.KeySpec{Namespace: "oauth-device", Version: "v1", Subject: rate.Subject{Kind: purpose, Value: fmt.Sprintf("%x", digest[:])}, Hash: true})
	if err != nil {
		return oauth.ErrUnavailable
	}
	decision, err := d.rates.Admit(ctx, rate.Request{Policy: policy, Key: key, Cost: 1, Now: d.core.Now()})
	if err != nil {
		if errors.Is(err, rate.ErrRejected) {
			return oauth.ErrAccessDenied
		}
		return postgres.DeviceError(ctx, err)
	}
	if !decision.Allowed {
		return oauth.ErrAccessDenied
	}
	return nil
}

func (d *Store) lookup(ctx context.Context, wire, client string, user bool) (postgres.DeviceIssuanceEnvelope, error) {
	pool, _ := d.core.DeviceSQL()
	for _, key := range d.config.LookupKeys {
		digest, err := d.digest(key, wire, client, user)
		if err != nil {
			return postgres.DeviceIssuanceEnvelope{}, oauth.ErrAccessDenied
		}
		r, err := d.storage.lookup(ctx, pool, d.config.Policy.TenantID, digest, user)
		if errors.Is(err, pgx.ErrNoRows) {
			continue
		}
		if err != nil {
			return postgres.DeviceIssuanceEnvelope{}, postgres.DeviceError(ctx, err)
		}
		if r.Details.Policy != d.config.Policy || r.Details.Issuer != d.env.Issuer.String() || r.Details.Environment != d.env.Environment || r.Details.Resource != d.env.Resource || !user && r.ClientID != client {
			return postgres.DeviceIssuanceEnvelope{}, oauth.ErrAccessDenied
		}
		return r, nil
	}
	return postgres.DeviceIssuanceEnvelope{}, oauth.ErrAccessDenied
}
func (d *Store) currentClient(ctx context.Context, r postgres.DeviceRecord) (oauth.Client, error) {
	c, err := d.core.Client(ctx, r.ClientID)
	if err != nil {
		return oauth.Client{}, err
	}
	if !c.DeviceAuthorization || c.Workload != nil || c.SubjectRegistration != nil || c.Version != r.Details.ClientVersion || postgres.DeviceClientFingerprint(c) != r.Details.ClientFingerprint || c.Resource != r.Details.Resource || !postgres.DeviceScopeSubset(r.Details.Scopes, c.Scopes) {
		return oauth.Client{}, oauth.ErrAccessDenied
	}
	return c, nil
}

// ExecuteDevice rechecks all actual native owners; public child projections do
// not bypass client authentication or current protected transaction admission.
func (d *Store) ExecuteDevice(ctx context.Context, e oauth.DeviceExecution) (out oauth.DeviceResult, err error) {
	defer func() {
		if recover() != nil {
			out = oauth.DeviceResult{Completion: oauth.Completion{Outcome: identity.CommitOutcomeUnknown, CommandID: out.Completion.CommandID}}
			err = oauth.ErrUnavailable
		}
	}()
	ctx, stop, err := d.bounded(ctx)
	if err != nil {
		return out, err
	}
	defer stop()
	if e.Policy != d.config.Policy || !postgres.DeviceText(e.Network, 128) || !postgres.DeviceActionSelected(e.Action) {
		return out, oauth.ErrInvalidRequest
	}
	if e.Action == oauth.DeviceIssue {
		return d.issue(ctx, e, nil, d.core.ExecuteIssuance)
	}
	if e.Action == oauth.DeviceApprove || e.Action == oauth.DeviceDeny {
		return d.decide(ctx, e)
	}
	return d.poll(ctx, e)
}

// ExecuteDeviceForSession explicitly selects native subject prebinding. It
// authenticates the real original session without importing approval or CSRF.
func (d *Store) ExecuteDeviceForSession(ctx context.Context, e oauth.DeviceExecution, source oauth.DeviceSessionProjection) (out oauth.DeviceResult, err error) {
	defer func() {
		if recover() != nil {
			out = oauth.DeviceResult{Completion: oauth.Completion{Outcome: identity.CommitOutcomeUnknown, CommandID: out.Completion.CommandID}}
			err = oauth.ErrUnavailable
		}
	}()
	ctx, stop, err := d.bounded(ctx)
	if err != nil {
		return out, err
	}
	defer stop()
	if e.Policy != d.config.Policy || e.Action != oauth.DeviceIssue || !postgres.DeviceText(e.Network, 128) {
		return out, oauth.ErrInvalidRequest
	}
	observed, err := d.core.ObserveDeviceReview(ctx, source, session.CSRFToken{}, "", false)
	if err != nil {
		return out, err
	}
	out, err = d.issue(ctx, e, &postgres.DeviceReview{Projection: source, Observed: observed}, d.core.ExecuteIssuance)
	if err != nil {
		return out, err
	}
	if _, err := d.core.ObserveDeviceReview(ctx, source, session.CSRFToken{}, "", false); err != nil {
		return oauth.DeviceResult{Completion: out.Completion}, err
	}
	return out, nil
}

func (d *Store) issue(ctx context.Context, e oauth.DeviceExecution, source *postgres.DeviceReview, execute func(context.Context, postgres.DeviceIssuanceInvocation) (oauth.DeviceResult, error)) (oauth.DeviceResult, error) {
	if e.DeviceCode != "" || e.UserCode != "" || e.Session.Request.Session.Token() != "" || e.GeneratedUserCode == "" {
		return oauth.DeviceResult{}, oauth.ErrInvalidRequest
	}
	c, err := d.core.BoundClient(ctx, e.Client.Client)
	if err != nil || !c.DeviceAuthorization || c.Workload != nil || c.SubjectRegistration != nil || e.Client.Issuer != d.env.Issuer || e.Client.Environment != d.env.Environment || e.Client.Resource != c.Resource || !postgres.DeviceScopeSubset(e.Client.Scopes, c.Scopes) {
		return oauth.DeviceResult{}, oauth.ErrAccessDenied
	}
	selected, err := postgres.DeviceSelectScopes(e.Client.Scopes)
	if err != nil {
		return oauth.DeviceResult{}, err
	}
	for _, scope := range selected {
		if d.core.OIDCScope(scope) {
			return oauth.DeviceResult{}, oauth.ErrInvalidScope
		}
	}
	proof, err := d.core.Authenticate(ctx, c, e.ClientAuthentication)
	if err != nil {
		return oauth.DeviceResult{}, err
	}
	wire, err := e.GeneratedDeviceCode.Reveal()
	if err != nil {
		return oauth.DeviceResult{}, oauth.ErrInvalidRequest
	}
	digest, err := d.digest(d.active, wire, c.ID, false)
	if err != nil {
		return oauth.DeviceResult{}, err
	}
	user, err := d.digest(d.active, e.GeneratedUserCode, "", true)
	if err != nil {
		return oauth.DeviceResult{}, err
	}
	id, err := identity.NewCommandID()
	if err != nil {
		return oauth.DeviceResult{}, oauth.ErrUnavailable
	}
	now := d.core.Now()
	directory, err := d.core.Directory(ctx)
	if err != nil || !directory.Enabled {
		return oauth.DeviceResult{}, postgres.DeviceError(ctx, err)
	}
	r := postgres.DeviceRecord{ID: string(id), Tenant: d.config.Policy.TenantID, ClientID: c.ID, LookupVersion: d.active.Version(), DeviceDigest: digest.Sum, UserDigest: user.Sum, State: "pending", Version: 1, LastCommand: id, CreatedAt: now, ExpiresAt: now.Add(d.config.Policy.TTL), NextPollAt: now.Add(d.config.Policy.PollInterval), Interval: d.config.Policy.PollInterval, Details: postgres.DeviceDetails{Policy: d.config.Policy, Issuer: d.env.Issuer.String(), Environment: d.env.Environment, Resource: c.Resource, ClientVersion: c.Version, ClientFingerprint: postgres.DeviceClientFingerprint(c), Scopes: selected, GlobalAuthorityID: directory.Query.GlobalAuthorityID, GlobalVersion: directory.GlobalVersion, TenantVersion: directory.TenantVersion}}
	invocation := postgres.DeviceInvocation{Client: c, Mutation: postgres.DeviceMutation{Action: e.Action, After: r}, Command: id, Network: e.Network, Authentication: proof, Codes: &postgres.DevicePreparation{Wire: wire, UserCode: e.GeneratedUserCode}, ExpectedIssuanceBinding: e.ExpectedIssuanceBinding}
	if source == nil {
		return d.core.Execute(ctx, invocation)
	}
	bindings, err := source.Observed.Session.Bindings()
	if err != nil || bindings.TenantID != r.Tenant {
		return oauth.DeviceResult{}, oauth.ErrAccessDenied
	}
	fields, err := sessionpg.OriginalSessionFields(source.Observed.Session)
	if err != nil {
		return oauth.DeviceResult{}, oauth.ErrAccessDenied
	}
	return execute(ctx, postgres.DeviceIssuanceInvocation{Invocation: invocation, Subject: &postgres.DeviceIssuanceSubject{User: bindings.UserID, Source: fields}, Session: source})
}

func (d *Store) execute(ctx context.Context, in postgres.DeviceInvocation, subject *postgres.DeviceIssuanceSubject) (oauth.DeviceResult, error) {
	if subject != nil {
		return d.core.ExecuteIssuance(ctx, postgres.DeviceIssuanceInvocation{Invocation: in, Subject: subject})
	}
	return d.core.Execute(ctx, in)
}

func (d *Store) decide(ctx context.Context, e oauth.DeviceExecution) (oauth.DeviceResult, error) {
	observed, err := d.core.ObserveDeviceReview(ctx, e.Session, e.CSRF, e.Origin, true)
	if err != nil {
		return oauth.DeviceResult{}, err
	}
	if err := d.admitRate(ctx, e.Network, false); err != nil {
		return oauth.DeviceResult{}, err
	}
	r, err := d.lookup(ctx, e.UserCode, "", true)
	if err != nil {
		return oauth.DeviceResult{}, err
	}
	c, err := d.currentClient(ctx, r.DeviceRecord)
	if err != nil {
		return oauth.DeviceResult{}, postgres.DeviceError(ctx, err)
	}
	if e.Action == oauth.DeviceDeny && r.State == "denied" {
		return oauth.DeviceResult{Completion: oauth.Completion{Outcome: identity.CommitOutcomeCommitted, Replayed: true}, Condition: oauth.DeviceDenied}, nil
	}
	if r.State != "pending" || !d.core.Now().Before(r.ExpiresAt) {
		return oauth.DeviceResult{}, oauth.ErrAccessDenied
	}
	id, err := identity.NewCommandID()
	if err != nil {
		return oauth.DeviceResult{}, oauth.ErrUnavailable
	}
	after := r.DeviceRecord
	after.Version++
	after.LastCommand = id
	after.State = "denied"
	m := postgres.DeviceMutation{Action: e.Action, Before: r.DeviceRecord, After: after, Condition: oauth.DeviceDenied}
	out, err := d.execute(ctx, postgres.DeviceInvocation{Client: c, Mutation: m, Command: id, Network: e.Network, Review: &postgres.DeviceReview{Projection: e.Session, Observed: observed, CSRF: e.CSRF}}, r.Subject)
	if err != nil {
		return out, err
	}
	if _, err := d.core.ObserveDeviceReview(ctx, e.Session, e.CSRF, e.Origin, true); err != nil {
		return oauth.DeviceResult{Completion: out.Completion}, err
	}
	return out, nil
}

func (d *Store) poll(ctx context.Context, e oauth.DeviceExecution) (oauth.DeviceResult, error) {
	c, err := d.core.BoundClient(ctx, e.Client.Client)
	if err != nil || !c.DeviceAuthorization || c.Workload != nil || c.SubjectRegistration != nil {
		return oauth.DeviceResult{}, oauth.ErrAccessDenied
	}
	proof, err := d.core.Authenticate(ctx, c, e.ClientAuthentication)
	if err != nil {
		return oauth.DeviceResult{}, err
	}
	if err := d.admitRate(ctx, e.Network, true); err != nil {
		return oauth.DeviceResult{}, err
	}
	r, err := d.lookup(ctx, e.DeviceCode, c.ID, false)
	if err != nil {
		return oauth.DeviceResult{}, err
	}
	if _, err := d.currentClient(ctx, r.DeviceRecord); err != nil {
		return oauth.DeviceResult{}, postgres.DeviceError(ctx, err)
	}
	if r.State == "denied" || r.State == "cancelled" || r.State == "consumed" {
		return oauth.DeviceResult{Completion: oauth.Completion{Outcome: identity.CommitOutcomeCommitted, Replayed: true}, Condition: oauth.DeviceDenied}, nil
	}
	if r.State == "expired" {
		return oauth.DeviceResult{Completion: oauth.Completion{Outcome: identity.CommitOutcomeCommitted, Replayed: true}, Condition: oauth.DeviceExpired}, nil
	}
	if r.State != "pending" && r.State != "approved" {
		return oauth.DeviceResult{}, oauth.ErrAccessDenied
	}
	now, err := d.core.DatabaseTime(ctx)
	if err != nil {
		return oauth.DeviceResult{}, err
	}
	now = now.UTC()
	id, err := identity.NewCommandID()
	if err != nil {
		return oauth.DeviceResult{}, oauth.ErrUnavailable
	}
	after := r.DeviceRecord
	after.Version++
	after.LastCommand = id
	condition := oauth.DevicePending
	switch {
	case e.Action == oauth.DeviceCancel:
		after.State = "cancelled"
		condition = oauth.DeviceDenied
	case !now.Before(r.ExpiresAt):
		after.State = "expired"
		condition = oauth.DeviceExpired
	case now.Before(r.NextPollAt):
		if r.Interval > 55*time.Second {
			after.State = "cancelled"
			condition = oauth.DeviceDenied
		} else {
			after.Interval += 5 * time.Second
			after.NextPollAt = now.Add(after.Interval)
			condition = oauth.DeviceSlowDown
		}
	case r.State == "approved":
		after.State = "consumed"
		condition = oauth.DeviceSucceeded
	default:
		after.NextPollAt = now.Add(r.Interval)
	}
	return d.execute(ctx, postgres.DeviceInvocation{Client: c, Mutation: postgres.DeviceMutation{Action: e.Action, Before: r.DeviceRecord, After: after, Condition: condition}, Command: id, Network: e.Network, Authentication: proof}, r.Subject)
}

// InspectDevice returns only a safe bounded prompt after shared abuse admission
// and repeated actual current session/client/subject/consent reads. It creates no
// domain command, audit, lifecycle or consent and never approves a complete URI.
func (d *Store) InspectDevice(ctx context.Context, e oauth.DeviceInspection) (out oauth.DevicePrompt, err error) {
	defer func() {
		if recover() != nil {
			out, err = oauth.DevicePrompt{}, oauth.ErrUnavailable
		}
	}()
	ctx, stop, err := d.bounded(ctx)
	if err != nil {
		return out, err
	}
	defer stop()
	if e.Policy != d.config.Policy {
		return out, oauth.ErrInvalidRequest
	}
	if err := d.admitRate(ctx, e.Network, false); err != nil {
		return out, err
	}
	if _, err := d.core.ObserveDeviceReview(ctx, e.Session, session.CSRFToken{}, "", false); err != nil {
		return out, err
	}
	r, err := d.lookup(ctx, e.UserCode, "", true)
	if err != nil {
		return out, err
	}
	c, err := d.currentClient(ctx, r.DeviceRecord)
	if err != nil {
		return out, postgres.DeviceError(ctx, err)
	}
	if err := d.core.InspectIssuanceCurrent(ctx, r, e.Session); err != nil {
		return out, err
	}
	again, err := d.lookup(ctx, e.UserCode, "", true)
	if err != nil || !postgres.SameDeviceRecord(r.DeviceRecord, again.DeviceRecord) || !postgres.SameDeviceIssuanceSubject(r.Subject, again.Subject) {
		return out, oauth.ErrAccessDenied
	}
	if _, err := d.currentClient(ctx, again.DeviceRecord); err != nil {
		return out, postgres.DeviceError(ctx, err)
	}
	if _, err := d.core.ObserveDeviceReview(ctx, e.Session, session.CSRFToken{}, "", false); err != nil {
		return out, err
	}
	if err := d.core.InspectIssuanceCurrent(ctx, again, e.Session); err != nil {
		return out, err
	}
	return oauth.DevicePrompt{ClientID: c.ID, ClientDisplay: c.ID, UserCode: e.UserCode, Resource: r.Details.Resource, Scopes: slices.Clone(r.Details.Scopes), ExpiresAt: r.ExpiresAt}, nil
}

// RecoverDevice authenticates original client/device or human/user-code custody
// and delegates metadata-only recovery to the existing sole coordinator.
func (d *Store) RecoverDevice(ctx context.Context, e oauth.DeviceRecovery) (out oauth.Completion, err error) {
	defer func() {
		if recover() != nil {
			out = oauth.Completion{Outcome: identity.CommitOutcomeUnknown, CommandID: e.CommandID}
			err = oauth.ErrUnavailable
		}
	}()
	ctx, stop, err := d.bounded(ctx)
	if err != nil {
		return out, err
	}
	defer stop()
	if e.Policy != d.config.Policy || !postgres.DeviceRecoverySelected(e.OperationID) {
		return out, oauth.ErrInvalidRequest
	}
	if _, err := identity.ParseCommandID(string(e.CommandID)); err != nil {
		return out, oauth.ErrInvalidRequest
	}
	var r postgres.DeviceIssuanceEnvelope
	var c oauth.Client
	var observed session.GetResult
	switch e.OperationID {
	case "identity.oauth-server.device-authorize":
		c, err = d.core.BoundClient(ctx, e.Client.Client)
		if err == nil {
			_, err = d.core.Authenticate(ctx, c, e.ClientAuthentication)
		}
		r.DeviceRecord = postgres.DeviceRecord{ID: string(e.CommandID), Tenant: d.config.Policy.TenantID, ClientID: c.ID}
	case "identity.oauth-server.device-token":
		c, err = d.core.BoundClient(ctx, e.Client.Client)
		if err == nil {
			_, err = d.core.Authenticate(ctx, c, e.ClientAuthentication)
		}
		if err == nil {
			r, err = d.lookup(ctx, e.DeviceCode, c.ID, false)
		}
	default:
		observed, err = d.core.ObserveDeviceReview(ctx, e.Session, session.CSRFToken{}, "", false)
		if err == nil {
			r, err = d.lookup(ctx, e.UserCode, "", true)
		}
		if err == nil {
			c, err = d.currentClient(ctx, r.DeviceRecord)
		}
	}
	if err != nil {
		return out, postgres.DeviceError(ctx, err)
	}
	return d.core.Recover(ctx, c, r.DeviceRecord, e.CommandID, e.OperationID, observed)
}
