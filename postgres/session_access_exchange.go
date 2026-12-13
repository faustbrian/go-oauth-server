package oauthpostgres

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	capabilitypg "github.com/faustbrian/go-capability/postgres/identity"
	"github.com/faustbrian/go-capability/v2"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	oauth "github.com/faustbrian/go-oauth-server"
)

// SessionAccessConfig selects the private first-party JWT profile explicitly.
// Proof policy comes from the prepared proof owner. Signing borrows the same
// issuer's existing private authority; the PostgreSQL store remains its
// publication and compromise owner. The two independent key domains must not
// reuse the store's intent key. Keep previous digest keys while their signed
// grants remain usable.
type SessionAccessConfig struct {
	Signing              *oauth.SigningAuthority
	Lifetime             time.Duration
	SubjectKey           [32]byte
	CurrentDigestVersion uint32
	DigestKeys           map[uint32][32]byte
}

func (SessionAccessConfig) Format(f fmt.State, _ rune) {
	_, _ = f.Write([]byte("oauthpostgres.SessionAccessConfig(redacted)"))
}
func (SessionAccessConfig) MarshalJSON() ([]byte, error) { return nil, oauth.ErrInvalidRequest }
func (SessionAccessConfig) MarshalText() ([]byte, error) { return nil, oauth.ErrInvalidRequest }

// SessionAccessService composes the optional proof and signing owners. It
// starts no service, makes no key publication decision and does not change
// standard OAuth grant selection or discovery.
type SessionAccessService struct {
	proofs *SessionAccessProofService
	signer *oauth.SigningService
	config SessionAccessConfig
}

func (*SessionAccessService) Format(f fmt.State, _ rune) {
	_, _ = f.Write([]byte("oauthpostgres.SessionAccessService(redacted)"))
}
func (*SessionAccessService) MarshalJSON() ([]byte, error) { return nil, oauth.ErrInvalidRequest }
func (*SessionAccessService) MarshalText() ([]byte, error) { return nil, oauth.ErrInvalidRequest }

// NewSessionAccessService borrows a configured proof service, its primary
// store, and the existing signing authority. It performs no I/O. Select only
// after installing the opt-in private session access migration history.
func NewSessionAccessService(proofs *SessionAccessProofService, c SessionAccessConfig) (*SessionAccessService, error) {
	if proofs == nil || proofs.store == nil || c.Signing == nil ||
		c.Lifetime < time.Second || c.Lifetime > 5*time.Minute || c.Lifetime%time.Second != 0 ||
		c.Lifetime > proofs.store.config.Protocol.AccessTTL {
		return nil, oauth.ErrInvalidRequest
	}
	if c.SubjectKey == ([32]byte{}) || c.SubjectKey == proofs.store.config.IntentKey ||
		c.CurrentDigestVersion == 0 || len(c.DigestKeys) == 0 || len(c.DigestKeys) > 8 {
		return nil, oauth.ErrInvalidRequest
	}
	if _, exists := c.DigestKeys[c.CurrentDigestVersion]; !exists {
		return nil, oauth.ErrInvalidRequest
	}
	seen := map[[32]byte]bool{c.SubjectKey: true, proofs.store.config.IntentKey: true}
	for version, material := range c.DigestKeys {
		if version == 0 || material == ([32]byte{}) || seen[material] {
			return nil, oauth.ErrInvalidRequest
		}
		seen[material] = true
	}
	c.DigestKeys = maps.Clone(c.DigestKeys)
	signer, err := oauth.NewSigningService(c.Signing, proofs.store)
	if err != nil {
		return nil, oauth.ErrInvalidRequest
	}
	return &SessionAccessService{proofs: proofs, signer: signer, config: c}, nil
}

// SessionTokenRequest supplies current browser credentials and provenance from
// a successfully prepared proof. It cannot select the user, client, audience,
// scope or claim set. Proof custody is moved into the operation for this attempt.
type SessionTokenRequest struct {
	SessionAccessProofRequest
	Proof          capability.Proof
	ProofCommandID identity.CommandID
	GrantID        string
}

func (SessionTokenRequest) Format(f fmt.State, _ rune) {
	_, _ = f.Write([]byte("oauthpostgres.SessionTokenRequest(redacted)"))
}
func (SessionTokenRequest) MarshalJSON() ([]byte, error) { return nil, oauth.ErrInvalidRequest }
func (SessionTokenRequest) MarshalText() ([]byte, error) { return nil, oauth.ErrInvalidRequest }

// SessionTokenResult returns opaque JWT custody on first known commit only.
// A replay or ambiguous result uses the original command's metadata and does
// not grant the caller new proof or bearer custody.
type SessionTokenResult struct {
	AccessToken oauth.SessionAccessJWT
	ExpiresAt   time.Time
	Scopes      []string
	Completion  oauth.Completion
}

func (SessionTokenResult) Format(f fmt.State, _ rune) {
	_, _ = f.Write([]byte("oauthpostgres.SessionTokenResult(redacted)"))
}
func (SessionTokenResult) MarshalJSON() ([]byte, error) { return nil, oauth.ErrInvalidRequest }
func (SessionTokenResult) MarshalText() ([]byte, error) { return nil, oauth.ErrInvalidRequest }

const sessionAccessOperationID = sessionAccessProofPurpose

func sessionAccessOperation() identity.FeatureOperation {
	return identity.FeatureOperation{Owner: "oauth-server/oidc", OperationID: sessionAccessOperationID,
		SchemaID: sessionAccessOperationID + ".native-session-access-v1", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired}
}

type sessionAccessPhase struct {
	owner           *SessionAccessService
	participant     *capabilitypg.Participant
	plan            kernel.CapabilityPlan
	consentVersion  uint64
	consentDeadline time.Time
	delivery        oauth.SessionAccessJWT
	generated       uint64
}

// SessionToken consumes one previously committed proof with a fresh current
// browser session. Only the original acknowledged commit may return a JWT.
// After unknown completion retry with the same request key and proof bytes.
func (s *SessionAccessService) SessionToken(ctx context.Context, r SessionTokenRequest) (out SessionTokenResult, err error) {
	defer func() {
		if recover() != nil {
			out = SessionTokenResult{Completion: oauth.Completion{Outcome: identity.CommitOutcomeUnknown, CommandID: out.Completion.CommandID}}
			err = oauth.ErrUnavailable
		}
	}()
	if s == nil || s.proofs == nil || s.signer == nil || ctx == nil || r.Proof.ValidateBounds(1, 16<<10) != nil {
		return out, oauth.ErrInvalidRequest
	}
	if _, err := identity.ParseCommandID(string(r.ProofCommandID)); err != nil {
		return out, oauth.ErrInvalidRequest
	}
	if _, err := identity.ParseSubjectID(r.GrantID); err != nil {
		return out, oauth.ErrInvalidRequest
	}
	st := s.proofs.store
	if r.Origin != st.config.Protocol.Issuer.String() || !boundedText(r.Network, 128) {
		return out, oauth.ErrInvalidRequest
	}
	ctx, cancel, err := st.bounded(ctx)
	if err != nil {
		return out, err
	}
	defer cancel()
	browser, err := s.proofs.readBrowser(ctx, r.SessionAccessProofRequest, s.config.Lifetime)
	if err != nil {
		return out, err
	}
	grant := browser.grant
	grant.ID = r.GrantID
	proof, proofDigest, err := moveSessionAccessProof(ctx, r.Proof)
	if err != nil {
		return out, publicError(ctx, err, oauth.ErrAccessDenied)
	}
	defer discardSessionAccessProof(proof)
	intentDigest := st.intent("oauth-session-access-request-v1", string(r.ProofCommandID), r.GrantID, string(proofDigest[:]), string(browser.scopeDigest[:]), r.Origin, r.Network)
	intent, err := identity.NewRequestIntent([]identity.FeatureField{{Name: "oauth.session-access-intent", Value: identity.FeatureValue{Kind: identity.FeatureBytes, Bytes: intentDigest[:]}}})
	if err != nil {
		return out, err
	}
	p := &phase{store: st, client: browser.client, browser: r.Session, csrf: r.CSRF, observation: browser.observed, membershipObservation: browser.membership,
		sessionAccess: &sessionAccessPhase{owner: s, participant: capabilitypg.NewParticipant(), consentVersion: browser.consentVersion, consentDeadline: browser.consentDeadline},
		input: phaseInput{Schema: 1, Configuration: st.identity, Transition: issueSessionAccess, Grant: grant,
			Scopes: grant.Scopes, CreatedAt: grant.CreatedAt, ObservationUntil: browser.observationUntil, Intent: intentDigest, Network: r.Network}}
	p.bind("", sessionAccessOperationID, grant.ID)
	if err := st.coordinator(p); err != nil {
		return out, err
	}
	requestScope := kernel.RequestKeyScope{TenantID: r.TenantID, ActorID: identity.ActorID(grant.User), ActorKind: authorization.SubjectUser, Method: "POST", RouteID: sessionAccessOperationID}
	caller := p.caller()
	caller.Request.Resource = authorization.Resource{Type: "identity.request-admission", ID: authorization.ResourceID(requestScope.RouteID)}
	admission, err := p.coordinator.ResolveRequestKey(ctx, requestScope, r.RequestKey, intent, caller)
	if err != nil {
		var unknown identity.UnknownCommitError
		if errors.As(err, &unknown) {
			out.Completion = oauth.Completion{Outcome: identity.CommitOutcomeUnknown, CommandID: unknown.CommandID}
		}
		return out, publicError(ctx, err, oauth.ErrAccessDenied)
	}
	p.bind(admission.CommandID, sessionAccessOperationID, grant.ID)
	out.Completion.CommandID = admission.CommandID
	if err := p.requireSessionAccessOrigin(ctx, r.ProofCommandID); err != nil {
		return out, publicError(ctx, err, oauth.ErrAccessDenied)
	}
	history, err := p.coordinator.ObserveCommandAdmission(ctx, p.query(), p.caller())
	if err != nil {
		out.Completion.Outcome = history.Record.Outcome
		return out, publicError(ctx, err, oauth.ErrAccessDenied)
	}
	if !history.Absent {
		// A consumed proof no longer passes preparation. Observe its existing
		// command only; recovery can never sign again or reveal old custody.
		result, err := p.coordinator.RecoverFeatureCommand(ctx, p.query(), p.caller())
		out.Completion = oauth.Completion{Outcome: result.Outcome, CommandID: admission.CommandID, Replayed: true}
		return out, publicError(ctx, err, oauth.ErrAccessDenied)
	}
	plan, err := s.proofs.config.Capabilities.PrepareOAuthSessionTokenConsumption(ctx, st.pool, p.input.Binding, r.ProofCommandID, browser.scopeDigest, proof)
	if err != nil {
		return out, publicError(ctx, err, oauth.ErrAccessDenied)
	}
	p.sessionAccess.plan = plan
	result, err := p.execute(ctx)
	out.Completion = oauth.Completion{Outcome: result.Outcome, CommandID: admission.CommandID, Replayed: !p.applied}
	if err != nil {
		return out, publicError(ctx, err, oauth.ErrAccessDenied)
	}
	if result.Outcome != identity.CommitOutcomeCommitted || result.Binding != p.input.Binding || result.Feature == nil ||
		result.Feature.Operation != sessionAccessOperation() || result.Feature.AfterVersion != 1 {
		return out, oauth.ErrUnavailable
	}
	if !p.applied || p.sessionAccess.generated == 0 || p.output.Generation != p.sessionAccess.generated {
		out.Completion.Replayed = true
		return out, nil
	}
	if ctx.Err() != nil || !s.proofs.observationTime().Before(p.input.ObservationUntil) || !st.now().Before(p.input.Grant.ExpiresAt) {
		return out, oauth.ErrAccessDenied
	}
	out.AccessToken = p.sessionAccess.delivery
	out.ExpiresAt = p.input.Grant.ExpiresAt
	out.Scopes = slices.Clone(p.input.Grant.Scopes)
	return out, nil
}

func moveSessionAccessProof(ctx context.Context, incoming capability.Proof) (out capability.Proof, digest [32]byte, err error) {
	err = incoming.Transfer(ctx, func(_ context.Context, wire []byte) error {
		if len(wire) == 0 || len(wire) > 16<<10 {
			return oauth.ErrAccessDenied
		}
		parsed, err := capability.ParseProof(string(wire), capability.DefaultLimits())
		if err != nil {
			return oauth.ErrAccessDenied
		}
		out, digest = parsed, sha256.Sum256(wire)
		return nil
	})
	if err != nil {
		discardSessionAccessProof(out)
		return capability.Proof{}, [32]byte{}, oauth.ErrAccessDenied
	}
	return out, digest, nil
}

func discardSessionAccessProof(proof capability.Proof) {
	// Only the already-local secret must be erased if the request was canceled.
	_ = proof.Transfer(context.Background(), func(context.Context, []byte) error { return nil })
}

func (s *SessionAccessService) sessionAccessSubject(g grantRecord) string {
	mac := hmac.New(sha256.New, s.config.SubjectKey[:])
	_, _ = mac.Write([]byte("golib-private-session-subject-v1\x00"))
	_, _ = mac.Write(s.proofs.store.identity[:])
	for _, value := range []string{string(g.Tenant), string(g.User), g.ClientID} {
		var size [2]byte
		binary.BigEndian.PutUint16(size[:], uint16(len(value)))
		_, _ = mac.Write(size[:])
		_, _ = mac.Write([]byte(value))
	}
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

func (s *SessionAccessService) issuanceDigest(wire [32]byte, version uint32) (oauth.TokenDigest, error) {
	key, known := s.config.DigestKeys[version]
	if !known || version == 0 || wire == ([32]byte{}) {
		return oauth.TokenDigest{}, oauth.ErrInvalidRequest
	}
	mac := hmac.New(sha256.New, key[:])
	_, _ = mac.Write([]byte("golib-oauth-private-session-access-issuance-v1\x00"))
	_, _ = mac.Write(s.proofs.store.identity[:])
	var keyVersion [4]byte
	binary.BigEndian.PutUint32(keyVersion[:], version)
	_, _ = mac.Write(keyVersion[:])
	_, _ = mac.Write(wire[:])
	result := oauth.TokenDigest{KeyVersion: version}
	copy(result.Sum[:], mac.Sum(nil))
	return result, nil
}

// sessionAccessIssuance is the only private JWT projection retained by native
// preparation. Neither the signed JWT nor its unkeyed hash is persisted.
type sessionAccessIssuance struct {
	Digest     oauth.TokenDigest
	Kid        string
	Membership *sessionAccessMembershipSource `json:",omitempty"`
}

func (p *sessionAccessPhase) validIssuance(issued sessionAccessIssuance) bool {
	if p == nil || p.owner == nil || !boundedText(issued.Kid, 128) || issued.Digest.KeyVersion == 0 || issued.Digest.Sum == ([32]byte{}) {
		return false
	}
	_, retained := p.owner.config.DigestKeys[issued.Digest.KeyVersion]
	selected := p.owner.proofs.membership
	if selected == nil {
		return retained && issued.Membership == nil
	}
	return retained && issued.Membership != nil && issued.Membership.valid() && issued.Membership.OrganizationID == selected.organization
}

func (p *phase) generateSessionAccess(ctx context.Context, generation uint64) (*sessionAccessIssuance, error) {
	state := p.sessionAccess
	g := p.input.Grant
	now := p.store.now()
	if state == nil || state.generated != 0 || p.input.Transition != issueSessionAccess ||
		!now.Before(g.ExpiresAt) || !now.Before(state.plan.ExpiresAt) {
		return nil, identity.ForbiddenError{}
	}
	if _, err := state.owner.proofs.proofLifetime(p.observation, now); err != nil {
		return nil, err
	}
	s := state.owner
	snapshot, err := p.store.sessionAccessSnapshot(g, s.sessionAccessSubject(g), 1, state.consentVersion)
	if err != nil {
		return nil, err
	}
	claims, err := encodeSessionAccessClaims(snapshot)
	if err != nil {
		return nil, err
	}
	defer clear(claims)
	delivery, kid, err := s.signer.SignSessionAccessJWT(ctx, claims, g.ExpiresAt)
	if err != nil {
		return nil, err
	}
	wireDigest, err := delivery.Digest()
	if err != nil {
		return nil, err
	}
	digest, err := s.issuanceDigest(wireDigest, s.config.CurrentDigestVersion)
	if err != nil {
		return nil, err
	}
	issued := sessionAccessIssuance{Digest: digest, Kid: kid, Membership: g.SessionMembership}
	if !state.validIssuance(issued) {
		return nil, identity.ForbiddenError{}
	}
	state.delivery, state.generated = delivery, generation
	return &issued, nil
}

func (s *Store) requireSessionAccessSigning(ctx context.Context, w kernel.Work, expiry time.Time, keyID string) error {
	if !boundedText(keyID, 128) || expiry.IsZero() {
		return identity.ForbiddenError{}
	}
	rows, err := w.Query(ctx, `SELECT state FROM `+s.schema+`.signing_keys WHERE kid=$1 AND last_expiry>=$2 FOR SHARE`, keyID, expiry)
	if err != nil {
		return err
	}
	defer rows.Close()
	var state string
	if !rows.Next() || rows.Scan(&state) != nil || rows.Next() || rows.Err() != nil || state != "published" {
		return identity.ForbiddenError{}
	}
	return nil
}

// insertSessionAccessGrant writes the JWT grant and exact signing/commitment
// sidecar in the caller's existing capability-consuming Work. A sidecar
// failure aborts both inserts and the one-use capability consumption together.
func (s *Store) insertSessionAccessGrant(ctx context.Context, w kernel.Work, g grantRecord, issued sessionAccessIssuance) error {
	if issued.Digest.KeyVersion == 0 || issued.Digest.Sum == ([32]byte{}) || !boundedText(issued.Kid, 128) ||
		g.Version != 0 || g.ConsentID == "" || g.ConsentGeneration == 0 {
		return identity.ForbiddenError{}
	}
	source, err := json.Marshal(g.Source)
	if err != nil {
		return identity.UnavailableError{}
	}
	defer clear(source)
	scopes, err := json.Marshal(g.Scopes)
	if err != nil {
		return identity.UnavailableError{}
	}
	n, err := w.Exec(ctx, `INSERT INTO `+s.schema+`.grants
 (grant_id,tenant_id,user_id,client_id,client_version,client_fingerprint,source_session,scopes,resource,state,created_at,expires_at,version,consent_id,consent_generation)
 VALUES($1,$2,$3,$4,$5::numeric,$6,$7::jsonb,$8::jsonb,$9,'active',$10,$11,1,$12,$13::numeric)`,
		g.ID, string(g.Tenant), string(g.User), g.ClientID, strconv.FormatUint(g.ClientVersion, 10), g.ClientFingerprint[:],
		string(source), string(scopes), g.Resource, g.CreatedAt, g.ExpiresAt, g.ConsentID, strconv.FormatUint(g.ConsentGeneration, 10))
	if err != nil {
		return err
	}
	if n != 1 {
		return identity.ConflictError{}
	}
	n, err = w.Exec(ctx, `INSERT INTO `+s.schema+`.session_access_issuances(grant_id,digest_version,digest,kid) VALUES($1,$2,$3,$4)`,
		g.ID, int64(issued.Digest.KeyVersion), issued.Digest.Sum[:], issued.Kid)
	if err != nil {
		return err
	}
	if n != 1 {
		return identity.ConflictError{}
	}
	return s.insertSessionAccessMembership(ctx, w, g, issued)
}
