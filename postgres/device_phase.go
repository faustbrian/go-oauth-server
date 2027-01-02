package oauthpostgres

import (
	"context"
	"crypto/hmac"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	mfapostgres "github.com/faustbrian/go-identity/mfa/postgres"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	oauth "github.com/faustbrian/go-oauth-server"
	"github.com/faustbrian/go-oauth-server/postgres/internal/deviceaccess"
)

type deviceDetails struct {
	Policy                        oauth.DevicePolicy
	Issuer, Environment, Resource string
	ClientVersion                 uint64
	ClientFingerprint             [32]byte
	GlobalAuthorityID             string
	GlobalVersion, TenantVersion  uint64
	Scopes                        []string
	// Grant is genuinely absent until explicit authenticated approval. It is
	// the original core-owned provenance, not a device-selected subject.
	Grant *grantRecord `json:",omitempty"`
}
type deviceRecord struct {
	ID                               string
	Tenant                           identity.TenantID
	ClientID                         string
	LookupVersion                    uint32
	DeviceDigest, UserDigest         [32]byte
	State                            string
	Version                          uint64
	LastCommand                      identity.CommandID
	CreatedAt, ExpiresAt, NextPollAt time.Time
	Interval                         time.Duration
	Details                          deviceDetails
}
type deviceMutation struct {
	Action        oauth.DeviceAction
	Before, After deviceRecord
	Condition     oauth.DeviceCondition
	Issuance      *DeviceIssuanceSubject `json:",omitempty"`
}
type devicePreparation struct{ Wire, UserCode string }

func (deviceRecord) Format(f fmt.State, _ rune) {
	_, _ = f.Write([]byte("native device record(redacted)"))
}
func (deviceMutation) Format(f fmt.State, _ rune) {
	_, _ = f.Write([]byte("native device mutation(redacted)"))
}
func (devicePreparation) Format(f fmt.State, _ rune) {
	_, _ = f.Write([]byte("native device preparation(redacted)"))
}

func deviceOperation(name string) identity.FeatureOperation {
	op := identity.FeatureOperation{Owner: "oauth-server/device", OperationID: name, SchemaID: name + ".native-device-v1", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired}
	if name == "identity.oauth-server.device-authorize" || name == "identity.oauth-server.device-token" {
		op.SubjectRequirement = identity.FeatureSubjectAnonymousFlow
	}
	return op
}
func deviceOperationName(name string) bool {
	switch name {
	case "identity.oauth-server.device-authorize", "identity.oauth-server.device-approve", "identity.oauth-server.device-deny", "identity.oauth-server.device-token":
		return true
	}
	return false
}
func deviceOperations() []identity.FeatureOperation {
	return []identity.FeatureOperation{deviceOperation("identity.oauth-server.device-authorize"), deviceOperation("identity.oauth-server.device-approve"), deviceOperation("identity.oauth-server.device-deny"), deviceOperation("identity.oauth-server.device-token")}
}
func deviceOperationFor(action oauth.DeviceAction) string {
	switch action {
	case oauth.DeviceIssue:
		return "identity.oauth-server.device-authorize"
	case oauth.DeviceApprove:
		return "identity.oauth-server.device-approve"
	case oauth.DeviceDeny:
		return "identity.oauth-server.device-deny"
	case oauth.DevicePoll, oauth.DeviceCancel:
		return "identity.oauth-server.device-token"
	}
	return ""
}

func deviceTransition(a oauth.DeviceAction) transition {
	switch a {
	case oauth.DeviceIssue:
		return createDevice
	case oauth.DeviceApprove:
		return approveDevice
	case oauth.DeviceDeny:
		return denyDevice
	default:
		return pollDevice
	}
}

func (p *phase) deviceBinding() {
	if p.input.Device == nil {
		return
	}
	b := &p.input.Binding
	b.SchemaID = deviceOperation(b.OperationID).SchemaID
	if b.OperationID == "identity.oauth-server.device-authorize" || b.OperationID == "identity.oauth-server.device-token" {
		b.UserID = ""
		b.AnonymousFlowID = p.input.Grant.ID
		b.ActorID = identity.ActorID(p.client.ID)
		b.ActorKind = authorization.SubjectServiceAccount
	}
}
func (p *phase) deviceLifecycle() kernel.LifecyclePlan {
	m := p.input.Device
	before := m.Before.Version
	event := "oauth_device.polled.v1"
	switch {
	case m.Action == oauth.DeviceIssue:
		before = 0
		event = "oauth_device.created.v1"
	case m.Action == oauth.DeviceApprove:
		before = p.input.Grant.Version
		event = "grant.authorized.v1"
	case m.Action == oauth.DeviceDeny:
		event = "oauth_device.denied.v1"
	case m.Condition == oauth.DeviceSucceeded:
		before = p.input.Grant.Version
		event = "grant.code_exchanged.v1"
	case m.After.State == "expired":
		event = "oauth_device.expired.v1"
	case m.After.State == "cancelled":
		event = "oauth_device.cancelled.v1"
	}
	return kernel.LifecyclePlan{EventType: event, BeforeVersion: before, AfterVersion: before + 1}
}
func (p *phase) deviceAuditAction() string {
	switch p.input.Device.Action {
	case oauth.DeviceIssue:
		return "identity.oauth_server.authorize_device"
	case oauth.DeviceApprove:
		return "identity.oauth_server.approve_device"
	case oauth.DeviceDeny:
		return "identity.oauth_server.deny_device"
	default:
		return "identity.oauth_server.poll_device"
	}
}

func (p *phase) checkDevice(ctx context.Context, w kernel.Work, final bool) error {
	m := p.input.Device
	if p.device == nil || p.device.storage == nil || m == nil || p.device.policy != m.After.Details.Policy || p.input.Configuration != p.store.identity || !p.client.DeviceAuthorization || p.client.Workload != nil || p.client.SubjectRegistration != nil {
		return identity.ForbiddenError{}
	}
	if p.input.Grant.ClientFingerprint != clientFingerprint(p.client) || p.input.Grant.ClientVersion != p.client.Version {
		return identity.ForbiddenError{}
	}
	if err := p.requireManagedClient(ctx, w); err != nil {
		return err
	}
	now, err := w.DatabaseTime(ctx)
	if err != nil {
		return err
	}
	r := m.Before
	if m.Action == oauth.DeviceIssue {
		r = m.After
	}
	if m.Issuance != nil {
		if _, ok := p.device.storage.(deviceIssuanceStorage); !ok {
			return identity.ForbiddenError{}
		}
		if r.Details.Grant != nil && r.Details.Grant.User != m.Issuance.User {
			return identity.ForbiddenError{}
		}
		if m.Action == oauth.DeviceIssue {
			if err := p.checkDeviceIssuanceSource(ctx, w, now); err != nil {
				return err
			}
		} else if m.Action == oauth.DevicePoll || m.Action == oauth.DeviceCancel {
			if r.Details.Grant == nil {
				if err := p.checkDeviceSource(ctx, w, now, false); err != nil {
					return err
				}
			}
		}
		if (m.Action == oauth.DeviceApprove || m.Action == oauth.DeviceDeny) && p.input.Grant.User != m.Issuance.User {
			return identity.ForbiddenError{}
		}
		if m.Action == oauth.DeviceApprove || m.Action == oauth.DeviceDeny {
			original, err := sessionpg.OriginalSessionFromFields(r.Tenant, m.Issuance.User, m.Issuance.Source)
			if err != nil {
				return identity.ForbiddenError{}
			}
			derive, mfa, err := deviceSourceDerivation(original, sessionpg.OriginalSessionAdmission, sessionpg.OriginalMFAPasswordSessionAdmission)
			if err != nil {
				return err
			}
			directory, credential, policy, err := derive(p.store.config.Session.Profile, original, p.input.Binding)
			if err != nil {
				return err
			}
			// The factor is fenced before the directory, credential and
			// policy, in the same order as every other issuer session check.
			if mfa && m.Action == oauth.DeviceApprove {
				if err := mfapostgres.RequireOAuthDeviceSessionFactors(ctx, w, p, original); err != nil {
					return err
				}
			}
			if err := w.RequireActiveDirectoryAuthority(ctx, p, directory); err != nil {
				return err
			}
			if _, err := w.RequireActiveActorCredential(ctx, p, credential); err != nil {
				return err
			}
			if err := w.RequireActiveActorAuthorization(ctx, p, policy); err != nil {
				return err
			}
		}
	}
	if err := p.checkDeviceConsent(ctx, w, final); err != nil {
		return err
	}
	if m.Action == oauth.DeviceIssue && (now.Before(r.CreatedAt) || !now.Before(r.ExpiresAt)) {
		return identity.ForbiddenError{}
	}
	q := kernel.DirectoryAuthorityQuery{GlobalAuthorityID: r.Details.GlobalAuthorityID, TenantID: r.Tenant}
	if err := w.RequireActiveDirectoryAuthority(ctx, p, kernel.DirectoryAuthorityAdmission{Query: q, GlobalVersion: r.Details.GlobalVersion, TenantVersion: r.Details.TenantVersion}); err != nil {
		return err
	}
	if m.Action == oauth.DeviceIssue {
		if err := p.checkDeviceCodeUniqueness(ctx, w); err != nil {
			return err
		}
	}
	if m.Action == oauth.DeviceApprove || m.Action == oauth.DeviceDeny || m.Condition == oauth.DeviceSucceeded {
		if err := p.checkDeviceSource(ctx, w, now, m.Action == oauth.DeviceApprove || m.Action == oauth.DeviceDeny); err != nil {
			return err
		}
	}
	if m.Action == oauth.DeviceApprove || m.Action == oauth.DeviceDeny || m.Condition == oauth.DeviceSucceeded {
		if !now.Before(r.ExpiresAt) {
			return identity.ForbiddenError{}
		}
	}
	if m.Action != oauth.DeviceIssue || final {
		expected := m.Before
		if final && p.applied {
			expected = m.After
		}
		var err error
		if m.Issuance != nil {
			err = p.device.storage.(deviceIssuanceStorage).RequireIssuanceRecord(ctx, w, r, expected, m.Issuance)
		} else {
			err = p.device.storage.RequireRecord(ctx, w, r, expected)
		}
		if err != nil {
			return err
		}
	}
	if m.Action == oauth.DeviceApprove {
		old := p.input.Transition
		p.input.Transition = approveInteraction
		err := p.checkManagedConsent(ctx, w, final)
		p.input.Transition = old
		if err != nil {
			return err
		}
	}
	if m.Condition == oauth.DeviceSucceeded {
		if r.Details.Grant == nil {
			return identity.ForbiddenError{}
		}
		if err := p.checkGrantConsent(ctx, w, final); err != nil {
			return err
		}
		rows, err := w.Query(ctx, `SELECT state,version::text,source_session,scopes,resource,expires_at,client_version::text,client_fingerprint FROM `+p.store.schema+`.grants WHERE grant_id=$1 AND tenant_id=$2 AND user_id=$3 AND client_id=$4 FOR UPDATE`, p.input.Grant.ID, string(p.input.Grant.Tenant), string(p.input.Grant.User), p.client.ID)
		if err != nil {
			return err
		}
		defer rows.Close()
		if !rows.Next() {
			return identity.ForbiddenError{}
		}
		var state, version, resource, clientVersion string
		var source, scopes, fingerprint []byte
		var expiry time.Time
		if rows.Scan(&state, &version, &source, &scopes, &resource, &expiry, &clientVersion, &fingerprint) != nil || rows.Next() || rows.Err() != nil {
			return identity.UnavailableError{}
		}
		want := p.input.Grant.Version
		if final && p.applied {
			want++
		}
		var fields []identity.FeatureField
		var actualScopes []string
		if state != "active" || version != strconv.FormatUint(want, 10) || clientVersion != strconv.FormatUint(p.client.Version, 10) || !hmac.Equal(fingerprint, p.input.Grant.ClientFingerprint[:]) || resource != p.input.Grant.Resource || !expiry.Equal(p.input.Grant.ExpiresAt) || decodeJSON(source, &fields) != nil || !sameJSON(fields, p.input.Grant.Source) || decodeJSON(scopes, &actualScopes) != nil || !slices.Equal(actualScopes, p.input.Scopes) {
			return identity.ForbiddenError{}
		}
	}
	if m.Action == oauth.DevicePoll && m.Condition == oauth.DeviceSlowDown && (!now.Before(m.Before.NextPollAt) || m.After.Interval != m.Before.Interval+5*time.Second) {
		return identity.ForbiddenError{}
	}
	// Repeat database time after all current-owner and row waits. A token can
	// never be authorized by the earlier application/DB sample alone.
	now, err = w.DatabaseTime(ctx)
	if err != nil {
		return err
	}
	if m.Action == oauth.DeviceIssue && m.Issuance != nil {
		projection := oauth.DeviceSessionProjection{Request: oauth.DeviceSessionSourceRequest{TenantID: r.Tenant, Session: p.browser}, Session: p.observation}
		if projection.ValidateAt(now) != nil || projection.ValidateAt(p.store.now()) != nil || !now.Before(p.input.ObservationUntil) || !now.Before(r.ExpiresAt) {
			return identity.ForbiddenError{}
		}
	}
	if m.Action == oauth.DeviceApprove || m.Action == oauth.DeviceDeny || m.Condition == oauth.DeviceSucceeded {
		if !now.Before(r.ExpiresAt) {
			return identity.ForbiddenError{}
		}
	}
	if m.Condition == oauth.DeviceSucceeded {
		for _, a := range p.output.Artifacts {
			if !now.Before(a.ExpiresAt) {
				return identity.ForbiddenError{}
			}
		}
	}
	return nil
}

func (p *phase) checkDeviceSource(ctx context.Context, w kernel.Work, now time.Time, browser bool) error {
	g := p.input.Grant
	original, err := sessionpg.OriginalSessionFromFields(g.Tenant, g.User, g.Source)
	if err != nil {
		return identity.ForbiddenError{}
	}
	b := p.input.Binding
	single, multi := sessionDerivation(sessionpg.OriginalSessionAdmission), sessionDerivation(sessionpg.OriginalMFAPasswordSessionAdmission)
	if !browser {
		// The session owner derives original human expectations without
		// relabeling this actual client actor or anonymous device flow.
		single, multi = sessionpg.OriginalDeviceGrantAdmission, sessionpg.OriginalMFADeviceGrantAdmission
	}
	derive, mfa, err := deviceSourceDerivation(original, single, multi)
	if err != nil {
		return err
	}
	directory, credential, authz, err := derive(p.store.config.Session.Profile, original, b)
	if err != nil {
		return err
	}
	// Approval and the poll that issues the grant's tokens fence the source
	// session's original factor; denial, cancellation, expiry and empty polls
	// only reduce access and need no live factor.
	if m := p.input.Device; mfa && (browser && m.Action == oauth.DeviceApprove || !browser && m.Condition == oauth.DeviceSucceeded) {
		if err := mfapostgres.RequireOAuthDeviceSessionFactors(ctx, w, p, original); err != nil {
			return err
		}
	}
	if err := w.RequireActiveDirectoryAuthority(ctx, p, directory); err != nil {
		return err
	}
	if browser {
		if _, err := w.RequireActiveActorCredential(ctx, p, credential); err != nil {
			return err
		}
		if err := w.RequireActiveActorAuthorization(ctx, p, authz); err != nil {
			return err
		}
	} else {
		if _, err := w.RequireOAuthDeviceGrantSource(ctx, p, credential, authz); err != nil {
			return err
		}
	}
	if browser {
		if p.observation.ValidateAt(now) != nil || !now.Before(p.input.ObservationUntil) || (oauth.DeviceSessionProjection{Request: oauth.DeviceSessionSourceRequest{TenantID: g.Tenant, Session: p.browser}, Session: p.observation}).ValidateAt(now) != nil {
			return identity.ForbiddenError{}
		}
		if err := p.checkBrowser(original); err != nil {
			return err
		}
		if err := sessionpg.RequireSession(ctx, w, p.store.config.Session.Repository, original); err != nil {
			return err
		}
		matched := false
		for _, key := range p.store.config.CSRFKeys {
			bindings, _ := original.Bindings()
			if original.CSRFState().Check(session.CSRFBinding{TenantID: g.Tenant, SessionID: bindings.SessionID, SessionVersion: bindings.Version}, p.csrf, key) == nil {
				if err := sessionpg.RequireCSRF(ctx, w, p.store.config.Session.Repository, original, p.csrf, key); err != nil {
					return err
				}
				matched = true
				break
			}
		}
		if !matched {
			return identity.ForbiddenError{}
		}
	} else if p.store.config.RPInitiatedLogout {
		if err := p.store.endSession.RequireNotRevoked(ctx, w, p, original); err != nil {
			return err
		}
	}
	return nil
}

func (p *phase) checkDeviceCodeUniqueness(ctx context.Context, w kernel.Work) error {
	codes := p.deviceCodes
	if codes == nil {
		codes = p.output.DeviceCodes
	}
	if codes == nil || p.device == nil || len(p.device.lookupKeys) < 1 || len(p.device.lookupKeys) > 4 {
		return identity.ForbiddenError{}
	}
	lookups := make([]DeviceLookup, 0, len(p.device.lookupKeys))
	for _, key := range p.device.lookupKeys {
		user, err := p.device.digest(key, codes.UserCode, "", true)
		device, deviceErr := p.device.digest(key, codes.Wire, p.client.ID, false)
		if err != nil || deviceErr != nil {
			return identity.ForbiddenError{}
		}
		lookups = append(lookups, DeviceLookup{Version: key.Version(), User: user.Sum, Device: device.Sum})
	}
	err := p.device.storage.LockUnique(ctx, w, DeviceLookupScope{TenantID: p.input.Grant.Tenant, ClientID: p.client.ID, RecordID: p.input.Grant.ID}, lookups)
	var collision deviceaccess.CodeCollisionError
	if errors.As(err, &collision) {
		p.device.codeCollision = true
		return identity.ConflictError{}
	}
	return err
}

func (p *phase) mutateDevice(ctx context.Context, w kernel.Work) error {
	m := p.input.Device
	if m.Action == oauth.DeviceApprove {
		g := p.input.Grant
		source, err := json.Marshal(g.Source)
		if err != nil {
			return err
		}
		defer clear(source)
		scopes, err := json.Marshal(g.Scopes)
		if err != nil {
			return err
		}
		defer clear(scopes)
		n, err := w.Exec(ctx, `INSERT INTO `+p.store.schema+`.grants(grant_id,tenant_id,user_id,client_id,client_version,client_fingerprint,source_session,scopes,resource,state,created_at,expires_at,version) VALUES($1,$2,$3,$4,$5::numeric,$6,$7::jsonb,$8::jsonb,$9,'active',$10,$11,1)`, g.ID, string(g.Tenant), string(g.User), g.ClientID, strconv.FormatUint(g.ClientVersion, 10), g.ClientFingerprint[:], string(source), string(scopes), g.Resource, g.CreatedAt, g.ExpiresAt)
		if err != nil {
			return err
		}
		if n != 1 {
			return identity.ConflictError{}
		}
	}
	if m.Action == oauth.DeviceApprove || m.Condition == oauth.DeviceSucceeded {
		old := p.input.Transition
		if m.Action == oauth.DeviceApprove {
			p.input.Transition = approveInteraction
		} else {
			p.input.Transition = exchangeCode
		}
		err := p.mutateOAuth(ctx, w)
		p.input.Transition = old
		if err != nil {
			return err
		}
	} else if m.Before.Details.Grant != nil && (m.After.State == "expired" || m.After.State == "cancelled") {
		n, err := w.Exec(ctx, `UPDATE `+p.store.schema+`.grants SET state='revoked',version=version+1 WHERE grant_id=$1 AND tenant_id=$2 AND user_id=$3 AND client_id=$4 AND version=$5::numeric AND state='active'`, p.input.Grant.ID, string(p.input.Grant.Tenant), string(p.input.Grant.User), p.client.ID, strconv.FormatUint(p.input.Grant.Version, 10))
		if err != nil {
			return err
		}
		if n != 1 {
			return identity.ConflictError{}
		}
	}
	life := p.lifecycle()
	effect := DeviceEffect{Binding: p.input.Binding, Lifecycle: life, Digest: effectDigest(p.input.Binding, p.registration(), life)}
	mutation := DeviceMutation{Action: m.Action, Before: m.Before, After: m.After, Condition: m.Condition}
	if m.Issuance != nil {
		return p.device.storage.(deviceIssuanceStorage).ApplyIssuance(ctx, w, mutation, effect, m.Issuance)
	}
	return p.device.storage.Apply(ctx, w, mutation, effect)
}

// sessionDerivation is a session owner's pure mapping from a frozen source
// session to the expectations its live owners must still match.
type sessionDerivation func(sessionpg.IdentifierAdmissionConfig, session.Session, identity.CommandBinding) (kernel.DirectoryAuthorityAdmission, kernel.CredentialAdmission, kernel.UserAuthorizationAdmission, error)

// deviceSourceDerivation selects the derivation for a device source session:
// single for a session without a second factor, or multi for a password/MFA
// session whose second factor the issuer admits (internal/mfafactor, through
// sessionAMR). A recovery-code or any other MFA source is refused before Work
// touches it, as browserSessionAdmission refuses it at authorize. The bool
// reports an MFA source, whose factor the caller must fence.
func deviceSourceDerivation(original session.Session, single, multi sessionDerivation) (sessionDerivation, bool, error) {
	if original.MFAAuthentication() == (session.MFAAuthentication{}) {
		return single, false, nil
	}
	if _, err := sessionAMR(original); err != nil {
		return nil, false, identity.ForbiddenError{}
	}
	return multi, true, nil
}

func (p *phase) checkDeviceIssuanceSource(ctx context.Context, w kernel.Work, now time.Time) error {
	g := p.input.Grant
	original, err := sessionpg.OriginalSessionFromFields(g.Tenant, g.User, g.Source)
	if err != nil {
		return identity.ForbiddenError{}
	}
	derive, mfa, err := deviceSourceDerivation(original, sessionpg.OriginalDeviceIssuanceAdmission, sessionpg.OriginalMFADeviceIssuanceAdmission)
	if err != nil {
		return err
	}
	directory, credential, policy, err := derive(p.store.config.Session.Profile, original, p.input.Binding)
	if err != nil {
		return err
	}
	if mfa {
		if err := mfapostgres.RequireOAuthDeviceSessionFactors(ctx, w, p, original); err != nil {
			return err
		}
	}
	if err := w.RequireActiveDirectoryAuthority(ctx, p, directory); err != nil {
		return err
	}
	if _, err := w.RequireOAuthDeviceIssuanceSource(ctx, p, credential, policy); err != nil {
		return err
	}
	projection := oauth.DeviceSessionProjection{Request: oauth.DeviceSessionSourceRequest{TenantID: g.Tenant, Session: p.browser}, Session: p.observation}
	if projection.ValidateAt(now) != nil || projection.ValidateAt(p.store.now()) != nil || !now.Before(p.input.ObservationUntil) {
		return identity.ForbiddenError{}
	}
	fields, err := sessionpg.OriginalSessionFields(p.observation.Session)
	if err != nil || !sameJSON(fields, g.Source) {
		return identity.ForbiddenError{}
	}
	bindings, err := original.Bindings()
	if err != nil {
		return identity.ForbiddenError{}
	}
	token, err := session.ParseToken(p.browser.Token())
	if err != nil {
		return identity.ForbiddenError{}
	}
	matched := false
	for _, key := range p.store.config.Session.Validation.LookupKeys {
		digest, err := token.Digest(key, string(bindings.TenantID))
		if err == nil && digest.KeyVersion == bindings.Lookup.KeyVersion && hmac.Equal(digest.Sum[:], bindings.Lookup.Sum[:]) {
			matched = true
			break
		}
	}
	if !matched {
		return identity.ForbiddenError{}
	}
	// This remains a client-owned anonymous command, not a browser command.
	// The native observation authenticated the exact bearer; lock its original
	// session here without inventing a human actor or requiring approval CSRF.
	return sessionpg.RequireSession(ctx, w, p.store.config.Session.Repository, original)
}

func (p *phase) recoverDeviceParticipant(ctx context.Context, w kernel.RecoveryWork) (kernel.RecoveryStatus, error) {
	b, f, life, err := w.FeatureScope(p)
	if err != nil || f.Contributor != p.Descriptor() || f.Operation != deviceOperation(b.OperationID) || life.AfterVersion != life.BeforeVersion+1 {
		return kernel.RecoveryUnknown, identity.ForbiddenError{}
	}
	if p.device == nil || p.device.storage == nil {
		return kernel.RecoveryUnknown, identity.ForbiddenError{}
	}
	status, err := p.device.storage.Recover(ctx, w, DeviceEffect{Binding: b, Lifecycle: life, Digest: effectDigest(b, f, life)})
	if err != nil || status == kernel.RecoveryUnknown {
		return status, err
	}
	if life.EventType != "grant.authorized.v1" && life.EventType != "grant.code_exchanged.v1" {
		return status, nil
	}
	oauthStatus, err := p.recoverOAuthParticipant(ctx, w)
	if status == kernel.RecoveryNotCommitted {
		return oauthStatus, err
	}
	if err != nil || oauthStatus != kernel.RecoveryCommitted {
		return kernel.RecoveryUnknown, err
	}
	return kernel.RecoveryCommitted, nil
}
