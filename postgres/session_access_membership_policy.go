package oauthpostgres

import (
	"context"
	"errors"
	"time"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	oauth "github.com/faustbrian/go-oauth-server"
	organization "github.com/faustbrian/go-organization"
	organizationpg "github.com/faustbrian/go-organization/postgres"
)

type sessionAccessMembershipPolicy struct {
	organization organization.ID
	owner        *organizationpg.Repository
	sessions     *session.SessionService
}

// Organization credentialauthority retains nanosecond VerifiedAt values.
// Store.now is deliberately rounded for PostgreSQL command instants and can
// precede a fresh observation in the same microsecond; do not use it to
// validate or renew the in-memory owner's original evidence window.
func (s *Store) membershipObservationTime() time.Time {
	return s.config.Protocol.Clock.Now().UTC()
}

func (s *SessionAccessProofService) observationTime() time.Time {
	if s.membership != nil {
		return s.store.membershipObservationTime()
	}
	return s.store.now()
}

func (p *phase) privateSessionObservationTime() time.Time {
	if p.membershipPolicy() != nil {
		return p.store.membershipObservationTime()
	}
	return p.store.now()
}

// NewHumanMembershipSessionAccessProofService selects one organization's native
// password BEARER sessions. It never accepts cookie/CSRF sessions or infers
// membership from a tenant, creator or organization-owned key. Install the
// organization credential-authority, session selection and private membership
// issuance histories first. The same primary pool and session owners are
// borrowed; no transaction, listener, cache or background task is created.
// This does not change NewSessionAccessProofService or standard OAuth grants.
func NewHumanMembershipSessionAccessProofService(store *Store, c SessionAccessProofConfig, selected organization.ID) (*SessionAccessProofService, error) {
	if (organization.CredentialAuthorityQuery{TenantID: "validation", OrganizationID: selected, ActorID: "validation"}).Validate() != nil {
		return nil, oauth.ErrInvalidRequest
	}
	s, err := NewSessionAccessProofService(store, c)
	if err != nil {
		return nil, err
	}
	owner, err := organizationpg.NewRepository(store.pool, organizationpg.Config{MaximumDuration: store.config.Protocol.MaximumDuration})
	if err != nil {
		return nil, oauth.ErrInvalidRequest
	}
	profile := sessionpg.OrganizationPasswordSessionAdmission{Profile: store.config.Session.Profile, Authority: owner}
	sessions, err := sessionpg.NewSelectedSessionService(store.pool, sessionpg.SelectedSessionServiceConfig{
		Repository: store.config.Session.Repository, Validation: store.config.Session.Validation,
		Admission: sessionpg.SelectedSessionAdmissionConfig{SingleFactor: sessionpg.SingleFactorSessionAdmissionConfig{Verified: &profile.Profile}, OrganizationPassword: &profile},
	})
	if err != nil {
		return nil, oauth.ErrInvalidRequest
	}
	s.membership = &sessionAccessMembershipPolicy{organization: selected, owner: owner, sessions: sessions}
	return s, nil
}

func (s *SessionAccessProofService) readPrivateSession(ctx context.Context, r SessionAccessProofRequest) (session.GetResult, error) {
	if s.membership == nil {
		return s.store.recoverySession(ctx, RecoveryRequest{TenantID: r.TenantID, Session: r.Session})
	}
	// The native organization selection deliberately clears version-bound CSRF
	// and only supports bearer transport (session.NewOrganizationSelectionCommand).
	// Do not reinterpret a browser cookie as that supported native flow.
	if r.CSRF != (session.CSRFToken{}) {
		return session.GetResult{}, oauth.ErrAccessDenied
	}
	token, err := session.ParseToken(r.Session.Token())
	if err != nil {
		return session.GetResult{}, oauth.ErrAccessDenied
	}
	credential, err := session.NewCredential(session.CredentialBearer, token)
	if err != nil {
		return session.GetResult{}, oauth.ErrAccessDenied
	}
	observed, err := s.membership.sessions.Get(ctx, session.GetRequest{TenantID: r.TenantID, Credential: credential})
	if err != nil {
		return session.GetResult{}, publicError(ctx, err, oauth.ErrAccessDenied)
	}
	if observed.ValidateAt(s.observationTime()) != nil {
		return session.GetResult{}, oauth.ErrAccessDenied
	}
	return observed, nil
}

func membershipAccessError(ctx context.Context, err error) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if errors.Is(err, organization.ErrForbidden) {
		return oauth.ErrAccessDenied
	}
	return publicError(ctx, err, oauth.ErrAccessDenied)
}

func (p *phase) membershipPolicy() *sessionAccessMembershipPolicy {
	if p.sessionProof != nil {
		return p.sessionProof.owner.membership
	}
	if p.sessionAccess != nil {
		return p.sessionAccess.owner.proofs.membership
	}
	return nil
}

func (p *phase) requireSessionMembership(ctx context.Context, w kernel.Work, original session.Session) error {
	policy := p.membershipPolicy()
	if policy == nil {
		if p.input.Grant.SessionMembership != nil || p.membershipObservation != nil {
			return identity.ForbiddenError{}
		}
		return nil
	}
	if p.membershipObservation == nil || p.input.Grant.SessionMembership == nil {
		return identity.ForbiddenError{}
	}
	if _, err := sessionAccessMembershipEvidence(p.input.Grant, *p.membershipObservation, p.store.membershipObservationTime()); err != nil {
		return identity.ForbiddenError{}
	}
	if err := policy.owner.RequireOrganizationSession(ctx, w, p, original); err != nil {
		return err
	}
	return policy.owner.CredentialAuthority().RequireCredentialAuthority(ctx, w, p, *p.membershipObservation)
}
