package oauthpostgres

import (
	"context"
	"slices"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	oauth "github.com/faustbrian/go-oauth-server"
)

// deviceInvocation is the closed native staging input. Device orchestration
// supplies its row decision, never a phase, command binding or prepared grant.
// The core retains the registered contributor and the original durable shapes.
type deviceInvocation struct {
	client                  oauth.Client
	mutation                deviceMutation
	command                 identity.CommandID
	network                 string
	authentication          *clientAuthenticationSnapshot
	codes                   *devicePreparation
	review                  *deviceInvocationReview
	issuanceSession         *deviceInvocationReview
	expectedIssuanceBinding [32]byte
}

type deviceInvocationReview struct {
	projection oauth.DeviceSessionProjection
	observed   session.GetResult
	csrf       session.CSRFToken
}

type deviceRecoveryInvocation struct {
	client    oauth.Client
	record    deviceRecord
	command   identity.CommandID
	operation string
	observed  session.GetResult
}

// deviceParticipant borrows immutable device configuration for one invocation.
// It supplies device lookup policy, not command/coordinator or grant authority.
type deviceParticipant struct {
	policy        oauth.DevicePolicy
	lookupKeys    []oauth.TokenDigestKey
	issuer        oauth.Issuer
	environment   string
	storage       deviceStorage
	codeCollision bool
}

func (d *deviceParticipant) digest(key oauth.TokenDigestKey, wire, client string, user bool) (oauth.TokenDigest, error) {
	return oauth.DeviceLookupDigest(key, oauth.DeviceDigestScope{Issuer: d.issuer, Environment: d.environment, TenantID: d.policy.TenantID, VerificationURI: d.policy.VerificationURI, TokenEndpoint: d.policy.TokenEndpoint, ClientID: client, UserCode: user}, wire)
}

func (s *Store) stageDeviceInvocation(ctx context.Context, in deviceInvocation, participant *deviceParticipant) (*phase, error) {
	p := s.devicePhase(in.client, in.mutation, in.command, in.network, participant)
	p.input.ClientAuthentication = in.authentication
	p.deviceCodes = in.codes
	if issuance := in.issuanceSession; issuance != nil {
		p.browser = issuance.projection.Request.Session
		p.observation = issuance.projection.Session
		p.input.ObservationUntil = issuance.projection.Session.ValidUntil()
	}
	if in.review == nil {
		return p, nil
	}

	review := in.review
	p.browser = review.projection.Request.Session
	p.observation = review.projection.Session
	p.csrf = review.csrf
	p.input.ObservationUntil = review.projection.Session.ValidUntil()
	b, _ := review.observed.Session.Bindings()
	source, err := sessionpg.OriginalSessionFields(review.observed.Session)
	if err != nil {
		return nil, oauth.ErrAccessDenied
	}
	p.input.Grant.User = b.UserID
	p.input.Grant.Source = source
	if subject := in.mutation.Issuance; subject != nil && b.UserID != subject.User {
		return nil, oauth.ErrAccessDenied
	}
	if in.mutation.Action == oauth.DeviceApprove {
		p.input.Grant.Version = 1
		p.input.Grant.CreatedAt = p.input.CreatedAt
		p.input.Grant.ExpiresAt = p.input.CreatedAt.Add(s.config.Protocol.RefreshTTL)
		consent, err := s.prepareConsent(ctx, p.input.Grant)
		if err != nil {
			return nil, err
		}
		p.input.Consent = consent
		g := p.input.Grant
		g.Version = 2
		g.ConsentID = consent.ID
		g.ConsentGeneration = consent.Generation
		p.input.Device.After.State = "approved"
		p.input.Device.After.Details.Grant = &g
		p.input.Device.Condition = ""
	}
	p.bind(in.command, deviceOperationFor(in.mutation.Action), in.mutation.Before.ID)
	return p, nil
}

// deviceGrant is the grant a device command acts on. Once the record holds an
// approved grant, its own frozen grant and source session are authoritative
// and nothing supplied beside the record replaces them; before approval the
// record's issuance subject supplies the source.
func deviceGrant(c oauth.Client, m deviceMutation, r deviceRecord) grantRecord {
	g := grantRecord{ID: r.ID, Tenant: r.Tenant, ClientID: c.ID, ClientVersion: c.Version, ClientFingerprint: clientFingerprint(c), Resource: r.Details.Resource, Scopes: slices.Clone(r.Details.Scopes), CreatedAt: r.CreatedAt, ExpiresAt: r.ExpiresAt}
	if r.Details.Grant != nil {
		g = *r.Details.Grant
		g.Source = slices.Clone(g.Source)
		g.Scopes = slices.Clone(g.Scopes)
	} else if m.Issuance != nil {
		g.User = m.Issuance.User
		g.Source = slices.Clone(m.Issuance.Source)
	}
	return g
}

func (s *Store) devicePhase(c oauth.Client, m deviceMutation, id identity.CommandID, network string, participant *deviceParticipant) *phase {
	r := m.Before
	if m.Action == oauth.DeviceIssue {
		r = m.After
	}
	g := deviceGrant(c, m, r)
	p := &phase{store: s, client: c, device: participant, input: phaseInput{Schema: 1, Configuration: s.identity, Transition: deviceTransition(m.Action), Grant: g, Scopes: slices.Clone(r.Details.Scopes), CreatedAt: s.now(), Intent: s.intent("device-command-v1", deviceOperationFor(m.Action), string(id), r.ID, network), Network: network, Device: &m}}
	p.bind(id, deviceOperationFor(m.Action), r.ID)
	return p
}

func (s *Store) executeDeviceInvocation(ctx context.Context, in deviceInvocation, participant *deviceParticipant) (oauth.DeviceResult, error) {
	// Collision evidence belongs to this invocation, never the shared bridge.
	owned := *participant
	owned.codeCollision = false
	p, err := s.stageDeviceInvocation(ctx, in, &owned)
	if err != nil {
		return oauth.DeviceResult{}, err
	}
	var binding [32]byte
	if in.mutation.Action == oauth.DeviceIssue {
		binding, err = s.deviceIssuanceBinding(in)
		if err != nil {
			return oauth.DeviceResult{}, err
		}
	}
	if in.expectedIssuanceBinding != ([32]byte{}) && in.expectedIssuanceBinding != binding {
		return oauth.DeviceResult{}, oauth.ErrAccessDenied
	}
	result, err := p.execute(ctx)
	out := oauth.DeviceResult{Completion: oauth.Completion{Outcome: result.Outcome, CommandID: in.command, Replayed: !p.applied}}
	if hint := p.deviceCollisionRetry(ctx, result, err, binding); hint != nil {
		out.Completion.Outcome = identity.CommitOutcomeNotCommitted
		out.Completion.Replayed = false
		return out, hint
	}
	if in.mutation.Action == oauth.DeviceApprove || in.mutation.Action == oauth.DeviceDeny {
		out.Condition = p.input.Device.Condition
	} else if in.mutation.Action != oauth.DeviceIssue {
		out.Condition, out.Interval = in.mutation.Condition, in.mutation.After.Interval
	}
	if err != nil {
		return out, publicError(ctx, err, oauth.ErrAccessDenied)
	}
	if in.mutation.Action == oauth.DeviceIssue || in.mutation.Action == oauth.DevicePoll || in.mutation.Action == oauth.DeviceCancel {
		if err := s.finishClientAuthentication(ctx, in.client, in.authentication, p.input.ClientAuthentication); err != nil {
			if in.mutation.Action != oauth.DeviceIssue {
				return oauth.DeviceResult{Completion: out.Completion}, err
			}
			return out, err
		}
	}
	return p.deviceResult(in, out)
}

// Historical and unknown outcomes are metadata only, even if preparation is
// still in memory. Only this invocation's acknowledged apply can reveal output.
func (p *phase) deviceResult(in deviceInvocation, out oauth.DeviceResult) (oauth.DeviceResult, error) {
	if out.Completion.Outcome != identity.CommitOutcomeCommitted || !p.applied {
		return out, nil
	}
	if in.mutation.Action == oauth.DeviceIssue {
		r := in.mutation.After
		if p.output.DeviceCodes == nil || !p.store.now().Before(r.ExpiresAt) {
			return out, oauth.ErrUnavailable
		}
		out.DeviceCode, _ = oauth.ParseToken(p.output.DeviceCodes.Wire)
		out.UserCode = p.output.DeviceCodes.UserCode
		out.ExpiresAt, out.Interval = r.ExpiresAt, r.Interval
	} else if in.mutation.Condition == oauth.DeviceSucceeded {
		out.Tokens = oauth.TokenResult{Outcome: out.Completion.Outcome, CommandID: in.command, AccessToken: p.generatedToken(oauth.TokenAccess), RefreshToken: p.generatedToken(oauth.TokenRefresh), ExpiresAt: p.generatedExpiry(oauth.TokenAccess), Resource: in.client.Resource, Scopes: slices.Clone(in.mutation.Before.Details.Scopes)}
	}
	return out, nil
}

func (s *Store) recoverDeviceInvocation(ctx context.Context, in deviceRecoveryInvocation, participant *deviceParticipant) (oauth.Completion, error) {
	p := s.devicePhase(in.client, deviceMutation{Before: in.record, After: in.record}, in.command, "", participant)
	p.input.Binding.OperationID = in.operation
	p.input.Binding.SchemaID = deviceOperation(in.operation).SchemaID
	if in.operation == "identity.oauth-server.device-authorize" || in.operation == "identity.oauth-server.device-token" {
		p.input.Binding.UserID = ""
		p.input.Binding.AnonymousFlowID = in.record.ID
		p.input.Binding.ActorID = identity.ActorID(in.client.ID)
		p.input.Binding.ActorKind = authorization.SubjectServiceAccount
	} else {
		b, _ := in.observed.Session.Bindings()
		p.input.Binding.UserID = b.UserID
		p.input.Binding.ActorID = identity.ActorID(b.UserID)
		p.input.Binding.ActorKind = authorization.SubjectUser
		p.input.Binding.AnonymousFlowID = ""
	}
	if err := s.coordinator(p); err != nil {
		return oauth.Completion{}, err
	}
	result, err := p.coordinator.RecoverFeatureCommand(ctx, p.query(), p.caller())
	out := oauth.Completion{Outcome: result.Outcome, CommandID: in.command, Replayed: true}
	return out, publicError(ctx, err, oauth.ErrAccessDenied)
}
