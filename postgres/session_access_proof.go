package oauthpostgres

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"time"

	auth "github.com/faustbrian/go-authentication/v2"
	authv3 "github.com/faustbrian/go-authentication/v3"
	"github.com/faustbrian/go-authorization/v3"
	capabilitypg "github.com/faustbrian/go-capability/postgres/identity"
	"github.com/faustbrian/go-capability/v2"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	oauth "github.com/faustbrian/go-oauth-server"
	organization "github.com/faustbrian/go-organization"
	"github.com/jackc/pgx/v5"
)

const (
	sessionAccessProofOperation = "identity.oauth-server.session-token-prepare"
	sessionAccessProofPurpose   = "identity.oauth-server.session-token"
	sessionAccessProofCaveat    = "identity.oauth-server.session-token.binding"
	sessionAccessProofEvent     = "session_access.proof_issued.v1"
)

// SessionAccessProofConfig selects one configured browser client and one
// resource. Preparation issues no access grant and does not change standard
// /token behavior. Capability and encrypted preparation custody are borrowed
// from the existing issuer and must share the same retained key configuration.
type SessionAccessProofConfig struct {
	Capabilities                      *capabilitypg.Issuer
	Preparation                       *capabilitypg.IssuancePreparationCodec
	ProofAudience, ClientID, Resource string
	Scopes                            []string
	Lifetime                          time.Duration
}

// SessionAccessProofService prepares a private one-use session exchange proof
// within the existing native OAuth transaction coordinator. The zero value
// denies. No listener, pool, key, credential or background task is owned here.
type SessionAccessProofService struct {
	store      *Store
	config     SessionAccessProofConfig
	client     oauth.Client
	membership *sessionAccessMembershipPolicy
}

// NewSessionAccessProofService explicitly selects the preparatory profile.
// The first native profile supports the configured password-browser client and
// its existing managed consent custody, with no additional identity claims.
func NewSessionAccessProofService(store *Store, c SessionAccessProofConfig) (*SessionAccessProofService, error) {
	if store == nil || !store.config.ConsentManagement || c.Capabilities == nil || c.Preparation == nil ||
		!boundedText(c.ProofAudience, 128) || c.Lifetime < time.Second || c.Lifetime > time.Minute || c.Lifetime%time.Second != 0 ||
		c.Resource != store.config.Protocol.Resource || len(c.Scopes) == 0 || len(c.Scopes) > 16 {
		return nil, oauth.ErrInvalidRequest
	}
	catalog, err := oauth.NewScopeCatalog(c.Scopes)
	if err != nil {
		return nil, oauth.ErrInvalidRequest
	}
	c.Scopes = catalog.Scopes()
	for _, client := range store.config.Protocol.Clients {
		if client.ID == c.ClientID && client.Public && client.Workload == nil && client.Resource == c.Resource && scopeSubset(c.Scopes, client.Scopes) {
			return &SessionAccessProofService{store: store, config: c, client: client}, nil
		}
	}
	return nil, oauth.ErrInvalidRequest
}

// SessionAccessProofRequest borrows an authenticated browser credential and
// CSRF proof. A caller cannot select a client, subject, scope, or audience.
// The explicit human-membership constructor instead requires a genuine native
// organization-selected password bearer and a zero CSRF token; it never accepts
// a cookie or manufactures replacement browser state.
type SessionAccessProofRequest struct {
	TenantID        identity.TenantID
	Session         auth.BearerCredential
	CSRF            session.CSRFToken
	Origin, Network string
	RequestKey      identity.IdempotencyKey
}

func (SessionAccessProofRequest) Format(f fmt.State, _ rune) {
	_, _ = f.Write([]byte("oauthpostgres.SessionAccessProofRequest(redacted)"))
}
func (SessionAccessProofRequest) MarshalJSON() ([]byte, error) { return nil, oauth.ErrInvalidRequest }

// SessionAccessProofResult returns one proof only on first known commit.
// Historical and unknown completions carry no credential or renewed authority.
type SessionAccessProofResult struct {
	Proof      capability.Proof
	GrantID    string
	ExpiresAt  time.Time
	Completion oauth.Completion
}

func (SessionAccessProofResult) Format(f fmt.State, _ rune) {
	_, _ = f.Write([]byte("oauthpostgres.SessionAccessProofResult(redacted)"))
}
func (SessionAccessProofResult) MarshalJSON() ([]byte, error) { return nil, oauth.ErrInvalidRequest }

type sessionProofPhase struct {
	owner           *SessionAccessProofService
	consentVersion  uint64
	consentDeadline time.Time
	scopeDigest     [32]byte
	generated       uint64
}

// This private projection is serialized only inside the native authenticated
// preparation envelope. The outer envelope binds operation and generation;
// the capability checkpoint independently binds proof to the original plan.
type storedSessionProof struct {
	Grant      sessionProofStoredGrant
	Checkpoint []byte
	Proof      []byte
}

type sessionProofStoredGrant kernel.CapabilityPlan

func (s *storedSessionProof) release() {
	if s == nil {
		return
	}
	clear(s.Proof)
	clear(s.Checkpoint)
}

func (p *phase) releasePrivateProofMaterial() {
	p.output.SessionProof.release()
	p.output.SessionProof = nil
}

func (p *phase) generatePrivateSessionProof(ctx context.Context, generation uint64) (*storedSessionProof, error) {
	phase := p.sessionProof
	i := p.input
	if phase == nil || p.input.Transition != prepareSessionAccessProof || phase.generated != 0 || !p.store.now().Before(i.Grant.ExpiresAt) {
		return nil, identity.ForbiddenError{}
	}
	if _, err := phase.owner.proofLifetime(p.observation, p.store.now()); err != nil {
		return nil, err
	}
	c := phase.owner.config
	b := i.Binding
	issuedAt := i.CreatedAt.Truncate(time.Second)
	pending, err := c.Capabilities.Prepare(ctx, b, []capability.Payload{{Version: 1, Issuer: p.store.config.Protocol.Issuer.String(),
		Audiences: []string{c.ProofAudience}, Subject: string(b.UserID), Resource: i.Grant.ID,
		Operation: sessionAccessProofPurpose, IssuedAt: issuedAt, NotBefore: issuedAt, ExpiresAt: i.Grant.ExpiresAt, Tenant: string(b.TenantID),
		CorrelationID: string(b.CommandID), MaxUses: 1, Caveats: map[string]string{sessionAccessProofCaveat: base64.RawURLEncoding.EncodeToString(phase.scopeDigest[:])}}})
	if err != nil {
		return nil, err
	}
	plan, err := pending.Plan()
	if err != nil || len(plan.Grants) != 1 {
		return nil, identity.ForbiddenError{}
	}
	out := &storedSessionProof{Grant: sessionProofStoredGrant(plan.Grants[0])}
	out.Checkpoint, err = c.Preparation.CheckpointPreparation(ctx, pending, generation, func(_ context.Context, index uint16, proof []byte) error {
		if index != 0 || len(out.Proof) != 0 {
			return identity.ForbiddenError{}
		}
		out.Proof = slices.Clone(proof)
		return nil
	})
	if err != nil {
		out.release()
		return nil, err
	}
	phase.generated = generation
	return out, nil
}

func (p *phase) restorePrivateSessionProof(ctx context.Context, generation uint64) (capabilitypg.PreparedIssuance, error) {
	out := p.output.SessionProof
	if p.sessionProof == nil || out == nil || len(out.Proof) == 0 || len(out.Proof) > 16<<10 || out.Grant.Purpose != sessionAccessProofPurpose ||
		out.Grant.MaxUses != 1 || !out.Grant.ExpiresAt.Equal(p.input.Grant.ExpiresAt) {
		return capabilitypg.PreparedIssuance{}, identity.ForbiddenError{}
	}
	c := p.sessionProof.owner.config
	plan := kernel.CapabilityIssuancePlan{Contributor: c.Capabilities.Descriptor(), Grants: []kernel.CapabilityPlan{kernel.CapabilityPlan(out.Grant)}}
	return c.Preparation.RestorePreparation(ctx, p.input.Binding, generation, plan, out.Checkpoint)
}

func sessionProofOperation() identity.FeatureOperation {
	return identity.FeatureOperation{Owner: "oauth-server/oidc", OperationID: sessionAccessProofOperation,
		SchemaID: sessionAccessProofOperation + ".native-session-access-proof-v1", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired}
}

type sessionAccessBrowser struct {
	observed         session.GetResult
	client           oauth.Client
	grant            grantRecord
	consentVersion   uint64
	consentDeadline  time.Time
	scopeDigest      [32]byte
	membership       *organization.CredentialAuthorityObservation
	observationUntil time.Time
}

// readBrowser binds the same current browser, consent and scope for proof
// preparation and exchange. Each caller still keeps its original observation
// and repeats the owning fences inside its separate coordinator command.
func (s *SessionAccessProofService) readBrowser(ctx context.Context, r SessionAccessProofRequest, ttl time.Duration) (sessionAccessBrowser, error) {
	var result sessionAccessBrowser
	st := s.store
	observed, err := s.readPrivateSession(ctx, r)
	if err != nil {
		return result, publicError(ctx, err, oauth.ErrAccessDenied)
	}
	now := st.now()
	lifetime, err := s.proofLifetime(observed, now)
	if err != nil {
		return result, err
	}
	browser, err := observed.Session.Bindings()
	if err != nil || browser.TenantID != r.TenantID || s.membership == nil && !st.validPrivateProofCSRF(observed.Session, r.CSRF) {
		return result, oauth.ErrAccessDenied
	}
	client, err := st.checkedClient(ctx, s.client)
	if err != nil {
		return result, publicError(ctx, err, oauth.ErrAccessDenied)
	}
	source, err := sessionpg.OriginalSessionFields(observed.Session)
	if err != nil {
		return result, oauth.ErrAccessDenied
	}
	consent, consentDeadline, err := st.sessionProofConsent(ctx, r.TenantID, browser.UserID, client, s.config.Scopes)
	if err != nil {
		return result, err
	}
	expires := now.Truncate(time.Second).Add(ttl)
	if lifetime.ExpiresAt.Before(expires) {
		expires = lifetime.ExpiresAt
	}
	if !consentDeadline.IsZero() && consentDeadline.Before(expires) {
		expires = consentDeadline
	}
	// PostgreSQL instants may use the driver's location. Both signed formats
	// use whole UTC seconds; rounding down never extends either owner.
	expires = expires.UTC().Truncate(time.Second)
	if !expires.After(now) {
		return result, oauth.ErrAccessDenied
	}
	grant := grantRecord{Tenant: r.TenantID, User: browser.UserID, ClientID: client.ID, ClientVersion: client.Version,
		ClientFingerprint: clientFingerprint(client), Source: source, Scopes: s.config.Scopes, Resource: s.config.Resource,
		ConsentID: consent.ID, ConsentGeneration: consent.Generation, CreatedAt: now, ExpiresAt: expires}
	observationUntil := observed.ValidUntil()
	var membership *organization.CredentialAuthorityObservation
	if s.membership != nil {
		current, err := s.membership.owner.CredentialAuthority().ObserveCredentialAuthority(ctx, organization.CredentialAuthorityQuery{TenantID: grant.Tenant, OrganizationID: s.membership.organization, ActorID: grant.User})
		if err != nil {
			return result, membershipAccessError(ctx, err)
		}
		original, err := sessionAccessMembershipFromObservation(grant, current, st.membershipObservationTime())
		if err != nil {
			return result, err
		}
		grant.SessionMembership, membership = &original, &current
		observationUntil = resourceExpiry(observationUntil, current.ValidUntil)
	}
	digest, err := st.sessionAccessScopeDigest(grant, consent.Version, nil)
	if err != nil {
		return result, err
	}
	return sessionAccessBrowser{observed: observed, client: client, grant: grant, consentVersion: consent.Version,
		consentDeadline: consentDeadline, scopeDigest: digest, membership: membership, observationUntil: observationUntil}, nil
}

// Prepare checks fresh current session, selected client/consent and CSRF before
// staging an encrypted original proof. The capability issuer records issuance
// inside the existing command Work; no access grant or bearer is created here.
func (s *SessionAccessProofService) Prepare(ctx context.Context, r SessionAccessProofRequest) (out SessionAccessProofResult, err error) {
	defer func() {
		if recover() != nil {
			out = SessionAccessProofResult{Completion: oauth.Completion{Outcome: identity.CommitOutcomeUnknown, CommandID: out.Completion.CommandID}}
			err = oauth.ErrUnavailable
		}
	}()
	if s == nil || s.store == nil || ctx == nil || r.Origin != s.store.config.Protocol.Issuer.String() || !boundedText(r.Network, 128) || s.membership == nil && r.CSRF == (session.CSRFToken{}) {
		return out, oauth.ErrInvalidRequest
	}
	st := s.store
	ctx, stop, err := st.bounded(ctx)
	if err != nil {
		return out, err
	}
	defer stop()
	browser, err := s.readBrowser(ctx, r, s.config.Lifetime)
	if err != nil {
		return out, err
	}
	intentDigest := st.intent("oauth-session-proof-request-v1", string(browser.scopeDigest[:]), r.Origin, r.Network)
	intent, err := identity.NewRequestIntent([]identity.FeatureField{{Name: "oauth.session-proof-intent", Value: identity.FeatureValue{Kind: identity.FeatureBytes, Bytes: intentDigest[:]}}})
	if err != nil {
		return out, err
	}
	p := &phase{store: st, client: browser.client, browser: r.Session, csrf: r.CSRF, observation: browser.observed, membershipObservation: browser.membership,
		sessionProof: &sessionProofPhase{owner: s, consentVersion: browser.consentVersion, consentDeadline: browser.consentDeadline, scopeDigest: browser.scopeDigest},
		input: phaseInput{Schema: 1, Configuration: st.identity, Transition: prepareSessionAccessProof, Grant: browser.grant,
			Scopes: s.config.Scopes, CreatedAt: browser.grant.CreatedAt, ObservationUntil: browser.observationUntil, Intent: intentDigest, Network: r.Network}}
	p.bind("", sessionAccessProofOperation, "")
	if err := st.coordinator(p); err != nil {
		return out, err
	}
	scope := kernel.RequestKeyScope{TenantID: r.TenantID, ActorID: identity.ActorID(browser.grant.User), ActorKind: authorization.SubjectUser, Method: "POST", RouteID: sessionAccessProofOperation}
	caller := p.caller()
	caller.Request.Resource = authorization.Resource{Type: "identity.request-admission", ID: authorization.ResourceID(scope.RouteID)}
	admission, err := p.coordinator.ResolveRequestKey(ctx, scope, r.RequestKey, intent, caller)
	if err != nil {
		var unknown identity.UnknownCommitError
		if errors.As(err, &unknown) {
			out.Completion = oauth.Completion{Outcome: identity.CommitOutcomeUnknown, CommandID: unknown.CommandID}
		}
		return out, publicError(ctx, err, oauth.ErrAccessDenied)
	}
	grantID := st.intent("oauth-session-proof-grant-id-v1", string(admission.CommandID))
	p.input.Grant.ID = base64.RawURLEncoding.EncodeToString(grantID[:16])
	p.bind(admission.CommandID, sessionAccessProofOperation, p.input.Grant.ID)
	out.Completion.CommandID = admission.CommandID
	result, err := p.execute(ctx)
	out.Completion = oauth.Completion{CommandID: admission.CommandID, Outcome: result.Outcome, Replayed: !p.applied}
	defer p.releasePrivateProofMaterial()
	if err != nil {
		return out, publicError(ctx, err, oauth.ErrAccessDenied)
	}
	if result.Outcome != identity.CommitOutcomeCommitted || result.Binding != p.input.Binding || result.Feature == nil || result.Feature.Operation != sessionProofOperation() || result.Feature.AfterVersion != 1 {
		return out, oauth.ErrUnavailable
	}
	if !p.applied || p.sessionProof.generated == 0 || p.output.Generation != p.sessionProof.generated {
		out.Completion.Replayed = true
		return out, nil
	}
	if p.output.SessionProof == nil || ctx.Err() != nil || !s.observationTime().Before(p.input.ObservationUntil) || !st.now().Before(p.input.Grant.ExpiresAt) {
		return out, oauth.ErrAccessDenied
	}
	proof, err := capability.ParseProof(string(p.output.SessionProof.Proof), capability.DefaultLimits())
	if err != nil {
		return out, oauth.ErrUnavailable
	}
	out.Proof, out.ExpiresAt, out.GrantID = proof, p.input.Grant.ExpiresAt, p.input.Grant.ID
	return out, nil
}

func privateProofLifetime(observed session.GetResult, now time.Time) (session.Lifetime, error) {
	return privateProofLifetimeProfile(observed, now, "")
}

func (s *SessionAccessProofService) proofLifetime(observed session.GetResult, now time.Time) (session.Lifetime, error) {
	selected := ""
	if s.membership != nil {
		selected = string(s.membership.organization)
		now = s.observationTime()
	}
	return privateProofLifetimeProfile(observed, now, selected)
}

func privateProofLifetimeProfile(observed session.GetResult, now time.Time, selected string) (session.Lifetime, error) {
	denied := func() (session.Lifetime, error) { return session.Lifetime{}, oauth.ErrAccessDenied }
	if observed.ValidateAt(now) != nil {
		return denied()
	}
	s, err := observed.Session.Bindings()
	if err != nil {
		return denied()
	}
	a, err := s.Authority.Bindings()
	if err != nil || a.Organization.Present != (selected != "") || a.ActiveOrganizationID != selected || a.Factor.Present || a.Passkey.Present ||
		s.Authentication.Kind != session.AuthenticationVerified || s.Authentication.Proof.Method != "password" || s.Authentication.Proof.Assurance != authv3.AssuranceSingleFactor {
		return denied()
	}
	if selected != "" && observed.Session.CSRFState() != (session.CSRFState{}) {
		return denied()
	}
	proofTime := s.Authentication.Proof.IssuedAt
	life, err := observed.Session.Lifetime(now)
	if err != nil || !life.Fresh || proofTime.IsZero() || now.Before(proofTime) || !now.Before(proofTime.Add(15*time.Minute)) {
		return denied()
	}
	return life, nil
}

func (s *Store) validPrivateProofCSRF(original session.Session, token session.CSRFToken) bool {
	b, err := original.Bindings()
	if err != nil {
		return false
	}
	c := session.CSRFBinding{TenantID: b.TenantID, SessionID: b.SessionID, SessionVersion: b.Version}
	for _, key := range s.config.CSRFKeys {
		if original.CSRFState().Check(c, token, key) == nil {
			return true
		}
	}
	return false
}

func (s *Store) sessionProofConsent(ctx context.Context, tenant identity.TenantID, user identity.UserID, client oauth.Client, scopes []string) (consentRecord, time.Time, error) {
	if s.config.ConsentReuseTTL > 0 {
		// Private preparation is also noninteractive approval reuse. Apply the
		// existing owner's positive-TTL policy, including denial of legacy NULL.
		approval, err := s.readSilentConsent(ctx, client, grantRecord{Tenant: tenant, User: user, ClientID: client.ID, Scopes: scopes})
		if errors.Is(err, oauth.ErrConsentRequired) {
			return consentRecord{}, time.Time{}, oauth.ErrAccessDenied
		}
		if err != nil {
			return consentRecord{}, time.Time{}, err
		}
		return consentRecord{ID: approval.ID, Version: approval.Version, Generation: approval.Generation}, approval.ExpiresAt, nil
	}
	var id string
	err := s.pool.Raw().QueryRow(ctx, `SELECT consent_id FROM `+s.schema+`.consents WHERE tenant_id=$1 AND user_id=$2 AND client_id=$3 AND state='active'`, string(tenant), string(user), client.ID).Scan(&id)
	if errors.Is(err, pgx.ErrNoRows) {
		return consentRecord{}, time.Time{}, oauth.ErrAccessDenied
	}
	if err != nil {
		return consentRecord{}, time.Time{}, publicError(ctx, err, oauth.ErrAccessDenied)
	}
	record, err := s.readConsent(ctx, tenant, user, id)
	if err != nil {
		return consentRecord{}, time.Time{}, err
	}
	if record.State != "active" || record.ClientID != client.ID || record.ClientVersion != client.Version || record.Fingerprint != clientFingerprint(client) ||
		record.Generation == 0 || record.Version == 0 || !scopeSubset(scopes, record.Scopes) {
		return consentRecord{}, time.Time{}, oauth.ErrAccessDenied
	}
	return record, time.Time{}, nil
}

func (p *phase) requireSessionProofConsent(ctx context.Context, w kernel.Work, consentVersion uint64, consentDeadline time.Time) error {
	g := p.input.Grant
	ttl := p.store.config.ConsentReuseTTL
	approvalTimes := `,NULL::timestamptz,NULL::timestamptz`
	if ttl > 0 {
		approvalTimes = `,granted_at,expires_at`
	}
	rows, err := w.Query(ctx, `SELECT state,version::text,generation::text,client_version::text,client_fingerprint,scopes`+approvalTimes+` FROM `+p.store.schema+`.consents
WHERE consent_id=$1 AND tenant_id=$2 AND user_id=$3 AND client_id=$4 FOR SHARE`, g.ConsentID, string(g.Tenant), string(g.User), g.ClientID)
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
	var state, version, generation, clientVersion string
	var fingerprint, scopeWire []byte
	var granted, expiry *time.Time
	if rows.Scan(&state, &version, &generation, &clientVersion, &fingerprint, &scopeWire, &granted, &expiry) != nil || rows.Next() || rows.Err() != nil {
		return identity.UnavailableError{}
	}
	rows.Close()
	var scopes []string
	if decodeJSON(scopeWire, &scopes) != nil || state != "active" || version != strconv.FormatUint(consentVersion, 10) ||
		generation != strconv.FormatUint(g.ConsentGeneration, 10) || clientVersion != strconv.FormatUint(g.ClientVersion, 10) ||
		!slices.Equal(fingerprint, g.ClientFingerprint[:]) || !scopeSubset(g.Scopes, scopes) {
		return identity.ForbiddenError{}
	}
	if ttl > 0 {
		// Read after the lock: waiting for a concurrent consent update cannot
		// spend time outside either the original approval or the proof budget.
		now, err := w.DatabaseTime(ctx)
		if err != nil {
			return err
		}
		if granted == nil || expiry == nil || !expiry.Equal(consentDeadline) ||
			!expiry.After(*granted) || expiry.After(granted.Add(ttl)) || now.Before(*granted) ||
			!now.Before(*expiry) || !p.store.now().Before(*expiry) || g.ExpiresAt.After(*expiry) {
			return identity.ForbiddenError{}
		}
	}
	return nil
}
