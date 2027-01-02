package oauthpostgres

import (
	"context"
	"fmt"
	"slices"
	"time"

	authority "github.com/faustbrian/go-authorization/v3/postgres"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/risk"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	oauth "github.com/faustbrian/go-oauth-server"
	"github.com/faustbrian/go-oauth-server/postgres/internal/deviceaccess"
	"github.com/jackc/pgx/v5/pgxpool"
)

// DeviceBridge keeps device orchestration on the same native grant and
// transaction owner. Only this adapter's optional package can construct it.
type DeviceBridge struct {
	store       *Store
	participant *deviceParticipant
}

func (*DeviceBridge) Format(f fmt.State, _ rune) {
	_, _ = f.Write([]byte("oauth device bridge(redacted)"))
}

// DeviceEnvironment is the immutable, non-secret selection used by the native
// device adapter to bind its rate and stored lookup projections.
type DeviceEnvironment struct {
	Issuer          oauth.Issuer
	Environment     string
	Resource        string
	MaximumDuration time.Duration
}

// DeviceEnvironment returns only the original issuer's safe configuration.
func (s *Store) DeviceEnvironment(access deviceaccess.Key) (DeviceEnvironment, error) {
	if s == nil || !access.Valid() {
		return DeviceEnvironment{}, oauth.ErrInvalidRequest
	}
	c := s.config.Protocol
	return DeviceEnvironment{Issuer: c.Issuer, Environment: c.Environment, Resource: c.Resource, MaximumDuration: c.MaximumDuration}, nil
}

// BindDevice selects a storage participant for the existing native phase.
// Ordinary issuer construction never calls this method or imports the adapter.
func (s *Store) BindDevice(access deviceaccess.Key, policy oauth.DevicePolicy, lookupKeys []oauth.TokenDigestKey, storage deviceStorage) (*DeviceBridge, error) {
	if s == nil || !access.Valid() || !s.config.ConsentManagement || storage == nil || len(lookupKeys) < 1 || len(lookupKeys) > 4 {
		return nil, oauth.ErrInvalidRequest
	}
	if p := s.config.Protocol.ManagedClients; p != nil && p.TenantID != policy.TenantID {
		return nil, oauth.ErrInvalidRequest
	}
	for _, op := range deviceOperations() {
		a, err := s.config.Counters.CommandCounters.Policy.Admit(risk.Action(op.OperationID))
		if err != nil || a.PolicyVersion != s.config.Counters.PolicyVersion || a.Preflight != "" || a.Profile.Class != risk.Privileged || !slices.Equal(a.Profile.RequiredSignals, []string{"velocity"}) {
			return nil, oauth.ErrInvalidRequest
		}
	}
	owned := *s
	if owned.policy == nil {
		var err error
		owned.policy, err = authority.NewAuthorityStore(s.pool.Raw(), s.config.Protocol.MaximumDuration)
		if err != nil {
			return nil, oauth.ErrInvalidRequest
		}
	}
	return &DeviceBridge{store: &owned, participant: &deviceParticipant{policy: policy, lookupKeys: slices.Clone(lookupKeys), issuer: s.config.Protocol.Issuer, environment: s.config.Protocol.Environment, storage: storage}}, nil
}

// DeviceSQL is for the optional package's pre-transaction row lookup and
// existing rate owner. Device effects use the admitted Work, never this pool.
func (b *DeviceBridge) DeviceSQL() (*pgxpool.Pool, string) { return b.store.pool.Raw(), b.store.schema }

func (b *DeviceBridge) Bound(ctx context.Context) (context.Context, context.CancelFunc, error) {
	return b.store.bounded(ctx)
}

func (b *DeviceBridge) Now() time.Time { return b.store.now() }

func (b *DeviceBridge) DatabaseTime(ctx context.Context) (time.Time, error) {
	return b.store.introspectionTime(ctx)
}

func (b *DeviceBridge) RateDigest(purpose, network string) [32]byte {
	return b.store.intent("device-rate-v1", b.participant.issuer.String(), b.participant.environment, string(b.participant.policy.TenantID), purpose, network)
}

func (b *DeviceBridge) Client(ctx context.Context, id string) (oauth.Client, error) {
	return b.store.CurrentClient(ctx, id)
}

func (b *DeviceBridge) BoundClient(ctx context.Context, c oauth.Client) (oauth.Client, error) {
	return b.store.checkedClient(ctx, c)
}

func (b *DeviceBridge) OIDCScope(scope string) bool {
	return b.store.config.Protocol.OIDCScopes.Contains(scope)
}

// DeviceClientProof is the original opaque current client observation.
type DeviceClientProof = clientAuthenticationSnapshot

func (b *DeviceBridge) Authenticate(ctx context.Context, c oauth.Client, authentication oauth.ClientAuthentication) (*DeviceClientProof, error) {
	return b.store.authenticateClientSnapshot(ctx, c, authentication)
}

func (b *DeviceBridge) Directory(ctx context.Context) (kernel.DirectoryAuthorityRecord, error) {
	return b.store.domain.GetDirectoryAuthority(ctx, kernel.DirectoryAuthorityQuery{GlobalAuthorityID: b.store.config.Session.Profile.GlobalAuthorityID, TenantID: b.participant.policy.TenantID})
}

// ObserveDeviceReview retains exact current-session and original proof checks
// at the native owner instead of giving the adapter its CSRF keys.
func (b *DeviceBridge) ObserveDeviceReview(ctx context.Context, p oauth.DeviceSessionProjection, csrf session.CSRFToken, origin string, mutation bool) (session.GetResult, error) {
	if p.Request.TenantID != b.participant.policy.TenantID || p.ValidateAt(b.store.now()) != nil {
		return session.GetResult{}, oauth.ErrAccessDenied
	}
	// The MFA-capable reader also admits a password session completed with
	// TOTP, OTP or a security key; the device Work fences that factor.
	current, err := b.store.mfaBrowserSession(ctx, RecoveryRequest{TenantID: p.Request.TenantID, Session: p.Request.Session})
	if err != nil {
		return session.GetResult{}, err
	}
	actual, err := sessionpg.OriginalSessionFields(current.Session)
	if err != nil {
		return session.GetResult{}, oauth.ErrAccessDenied
	}
	original, err := sessionpg.OriginalSessionFields(p.Session.Session)
	if err != nil || !sameJSON(actual, original) || (oauth.DeviceSessionProjection{Request: p.Request, Session: current}).ValidateAt(b.store.now()) != nil {
		return session.GetResult{}, oauth.ErrAccessDenied
	}
	if mutation {
		if origin != b.participant.issuer.String() {
			return session.GetResult{}, oauth.ErrAccessDenied
		}
		bindings, _ := current.Session.Bindings()
		for _, key := range b.store.config.CSRFKeys {
			if current.Session.CSRFState().Check(session.CSRFBinding{TenantID: bindings.TenantID, SessionID: bindings.SessionID, SessionVersion: bindings.Version}, csrf, key) == nil {
				return current, nil
			}
		}
		return session.GetResult{}, oauth.ErrAccessDenied
	}
	return current, nil
}

// InspectCurrent conserves the original native user/consent checks for an
// optional device prompt. It reveals no grant record or authentication keys.
func (b *DeviceBridge) InspectCurrent(ctx context.Context, r DeviceRecord, review oauth.DeviceSessionProjection) error {
	return b.inspectCurrent(ctx, DeviceIssuanceEnvelope{DeviceRecord: r}, review)
}

// InspectIssuanceCurrent keeps the optional original subject separate from the
// approved grant while checking the same current native human owners.
func (b *DeviceBridge) InspectIssuanceCurrent(ctx context.Context, r DeviceIssuanceEnvelope, review oauth.DeviceSessionProjection) error {
	return b.inspectCurrent(ctx, r, review)
}

func (b *DeviceBridge) inspectCurrent(ctx context.Context, r DeviceIssuanceEnvelope, review oauth.DeviceSessionProjection) error {
	now, err := b.store.introspectionTime(ctx)
	if err != nil {
		return err
	}
	if r.State != "pending" && r.State != "approved" || !now.Before(r.ExpiresAt) {
		return oauth.ErrAccessDenied
	}
	directory, err := b.store.domain.GetDirectoryAuthority(ctx, kernel.DirectoryAuthorityQuery{GlobalAuthorityID: r.Details.GlobalAuthorityID, TenantID: r.Tenant})
	if err != nil {
		return publicError(ctx, err, oauth.ErrAccessDenied)
	}
	if !directory.Enabled || directory.GlobalVersion != r.Details.GlobalVersion || directory.TenantVersion != r.Details.TenantVersion {
		return oauth.ErrAccessDenied
	}
	if r.Details.Grant == nil {
		if r.State != "pending" {
			return oauth.ErrAccessDenied
		}
		if r.Subject == nil {
			return nil
		}
		bindings, err := review.Session.Session.Bindings()
		if err != nil || bindings.UserID != r.Subject.User {
			return oauth.ErrAccessDenied
		}
		g := grantRecord{Tenant: r.Tenant, User: r.Subject.User, Source: r.Subject.Source}
		if r.Subject.Consent != nil {
			g.ClientID, g.ClientVersion, g.ClientFingerprint, g.Scopes = r.ClientID, r.Details.ClientVersion, r.Details.ClientFingerprint, r.Details.Scopes
			if err := b.store.inspectDeviceConsent(ctx, g, *r.Subject.Consent, false); err != nil {
				return err
			}
		}
		_, err = b.store.introspectionAuthority(ctx, g, now)
		return publicError(ctx, err, oauth.ErrAccessDenied)
	}
	bindings, err := review.Session.Session.Bindings()
	g := *r.Details.Grant
	if err != nil || bindings.UserID != g.User {
		return oauth.ErrAccessDenied
	}
	if _, err := b.store.introspectionAuthority(ctx, g, now); err != nil {
		return publicError(ctx, err, oauth.ErrAccessDenied)
	}
	if r.Subject != nil && r.Subject.Consent != nil {
		if err := b.store.inspectDeviceConsent(ctx, g, *r.Subject.Consent, true); err != nil {
			return err
		}
	}
	valid, err := b.store.consentLookupState(ctx, &g)
	if err != nil || !valid {
		return oauth.ErrAccessDenied
	}
	return nil
}

// DevicePreparation is the original sealed issuance output for one invocation.
type DevicePreparation = devicePreparation

// DeviceInvocation submits a typed decision to the sole native coordinator.
type DeviceInvocation struct {
	Client         oauth.Client
	Mutation       DeviceMutation
	Command        identity.CommandID
	Network        string
	Authentication *DeviceClientProof
	Codes          *DevicePreparation
	Review         *DeviceReview
	// Nonzero only restricts issue retries; it never replaces current admission.
	ExpectedIssuanceBinding [32]byte
}

type DeviceReview struct {
	Projection oauth.DeviceSessionProjection
	Observed   session.GetResult
	CSRF       session.CSRFToken
}

func (DeviceInvocation) Format(f fmt.State, _ rune) {
	_, _ = f.Write([]byte("oauth device invocation(redacted)"))
}
func (DeviceInvocation) MarshalJSON() ([]byte, error) { return nil, oauth.ErrInvalidRequest }
func (DeviceReview) Format(f fmt.State, _ rune) {
	_, _ = f.Write([]byte("oauth device review(redacted)"))
}
func (DeviceReview) MarshalJSON() ([]byte, error) { return nil, oauth.ErrInvalidRequest }

func (b *DeviceBridge) Execute(ctx context.Context, in DeviceInvocation) (oauth.DeviceResult, error) {
	return b.store.executeDeviceInvocation(ctx, nativeDeviceInvocation(in), b.participant)
}

func nativeDeviceInvocation(in DeviceInvocation) deviceInvocation {
	m := in.Mutation
	command := deviceInvocation{client: in.Client, mutation: deviceMutation{Action: m.Action, Before: m.Before, After: m.After, Condition: m.Condition}, command: in.Command, network: in.Network, authentication: in.Authentication, codes: in.Codes, expectedIssuanceBinding: in.ExpectedIssuanceBinding}
	if r := in.Review; r != nil {
		command.review = &deviceInvocationReview{projection: r.Projection, observed: r.Observed, csrf: r.CSRF}
	}
	return command
}

// DeviceIssuanceInvocation extends only selected execution. Subject remains
// immutable on every later transition; Session is present only at issuance.
type DeviceIssuanceInvocation struct {
	Invocation DeviceInvocation
	Subject    *DeviceIssuanceSubject
	Session    *DeviceReview
}

func (DeviceIssuanceInvocation) Format(f fmt.State, _ rune) {
	_, _ = f.Write([]byte("oauth device issuance invocation(redacted)"))
}

func (DeviceIssuanceInvocation) MarshalJSON() ([]byte, error) {
	return nil, oauth.ErrInvalidRequest
}

// ExecuteIssuance uses the existing sole coordinator and authoritative row.
func (b *DeviceBridge) ExecuteIssuance(ctx context.Context, in DeviceIssuanceInvocation) (oauth.DeviceResult, error) {
	if in.Subject == nil {
		return oauth.DeviceResult{}, oauth.ErrAccessDenied
	}
	command := nativeDeviceInvocation(in.Invocation)
	command.mutation.Issuance = in.Subject
	if s := in.Session; s != nil {
		if command.mutation.Action != oauth.DeviceIssue {
			return oauth.DeviceResult{}, oauth.ErrInvalidRequest
		}
		command.issuanceSession = &deviceInvocationReview{projection: s.Projection, observed: s.Observed}
	} else if command.mutation.Action == oauth.DeviceIssue {
		return oauth.DeviceResult{}, oauth.ErrAccessDenied
	}
	return b.store.executeDeviceInvocation(ctx, command, b.participant)
}

func (b *DeviceBridge) Recover(ctx context.Context, c oauth.Client, r DeviceRecord, command identity.CommandID, operation string, observed session.GetResult) (oauth.Completion, error) {
	return b.store.recoverDeviceInvocation(ctx, deviceRecoveryInvocation{client: c, record: r, command: command, operation: operation, observed: observed}, b.participant)
}

func DeviceClientFingerprint(c oauth.Client) [32]byte     { return clientFingerprint(c) }
func DeviceText(value string, maximum int) bool           { return boundedText(value, maximum) }
func DeviceScopeSubset(asked, allowed []string) bool      { return scopeSubset(asked, allowed) }
func DeviceSelectScopes(asked []string) ([]string, error) { return selectedScopes(asked) }
func DeviceActionSelected(action oauth.DeviceAction) bool { return deviceOperationFor(action) != "" }
func DeviceRecoverySelected(operation string) bool        { return deviceOperationName(operation) }
func DeviceError(ctx context.Context, err error) error {
	return publicError(ctx, err, oauth.ErrAccessDenied)
}
