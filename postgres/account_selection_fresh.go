package oauthpostgres

import (
	"context"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	oauth "github.com/faustbrian/go-oauth-server"
	database "github.com/faustbrian/go-postgres"
	"github.com/faustbrian/go-secret-envelope/v2/adapters/keyring"
)

// NewFreshAccountSelectionStore adds only default-subject select_account with
// max_age=0. The original actor, enrolled target and genuine new target session
// retain independent cookie/CSRF authority; ordinary selection stays unchanged.
func NewFreshAccountSelectionStore(pool *database.Pool, config Config, keys *keyring.Provider, accounts *sessionpg.AccountSetExecutor) (*Store, error) {
	s, err := NewAccountSelectionStore(pool, config, keys, accounts)
	if err == nil {
		s.selectedImmediateFreshness = true
	}
	return s, err
}

// NewPublicFreshAccountSelectionBearerUserInfoStore selects that same native
// freshness profile with the existing managed-public bearer UserInfo owner.
func NewPublicFreshAccountSelectionBearerUserInfoStore(pool *database.Pool, config Config, keys *keyring.Provider, accounts *sessionpg.AccountSetExecutor) (*Store, error) {
	s, err := NewPublicAccountSelectionBearerUserInfoStore(pool, config, keys, accounts)
	if err == nil {
		s.selectedImmediateFreshness = true
	}
	return s, err
}

func selectedAgeZero(request oauth.AuthorizationRequest) bool {
	return request.Prompt == "select_account" && request.MaxAge != nil && *request.MaxAge == 0
}

func (s *Store) admitsSelectedAge(request oauth.AuthorizationRequest) bool {
	return request.MaxAge == nil || s.selectedImmediateFreshness && selectedAgeZero(request) || s.selectedMaximumAge && selectedPositiveAge(request)
}

type selectedFreshCustody struct {
	observation session.GetResult
	csrf        session.CSRFToken
}

func (s *Store) selectedAuthenticationPolicy(ctx context.Context, c oauth.ContinuationCommand, target artifactRecord, client oauth.Client) (*authenticationSelection, error) {
	if target.Payload.Request.MaxAge == nil {
		if c.Request.AccountSelection.Reauthentication != nil || c.ReauthenticatedSelection.Authenticated {
			return nil, oauth.ErrAccessDenied
		}
		return s.authenticationPolicy(ctx, c.OIDC, client, target.Payload.Request, c.SelectedSession, nil)
	}
	if selectedPositiveAge(target.Payload.Request) && c.Request.AccountSelection.Reauthentication == nil {
		policy, err := s.authenticationPolicy(ctx, c.OIDC, client, target.Payload.Request, c.SelectedSession, &oauth.OIDCReauthenticationInput{OriginalSession: c.SelectedSession.Session, RequestedAt: target.Grant.CreatedAt})
		if err == nil && policy != nil && policy.Requirement == oauth.OIDCAuthenticationFresh {
			return nil, oauth.ErrLoginRequired
		}
		return policy, err
	}
	fresh := c.Request.AccountSelection.Reauthentication
	if fresh == nil {
		return nil, oauth.ErrLoginRequired
	}
	if !s.selectedImmediateFreshness || c.ReauthenticatedSelection.ValidateAt(s.now()) != nil || validateFreshSource(c.SelectedSession.Session, c.ReauthenticatedSelection, target.Grant.CreatedAt) != nil {
		return nil, oauth.ErrLoginRequired
	}
	bindings, err := c.ReauthenticatedSelection.Session.Bindings()
	if err != nil {
		return nil, oauth.ErrAccessDenied
	}
	csrfBinding := session.CSRFBinding{TenantID: bindings.TenantID, SessionID: bindings.SessionID, SessionVersion: bindings.Version}
	checked := false
	for _, key := range s.config.CSRFKeys {
		if c.ReauthenticatedSelection.Session.CSRFState().Check(csrfBinding, fresh.CSRF, key) == nil {
			checked = true
			break
		}
	}
	if !checked {
		return nil, oauth.ErrAccessDenied
	}
	policy, err := s.authenticationPolicy(ctx, c.OIDC, client, target.Payload.Request, c.ReauthenticatedSelection, &oauth.OIDCReauthenticationInput{OriginalSession: c.SelectedSession.Session, RequestedAt: target.Grant.CreatedAt})
	if err == nil && policy != nil && policy.Requirement == oauth.OIDCAuthenticationFresh {
		return nil, oauth.ErrLoginRequired
	}
	return policy, err
}

func (p *phase) captureSelectedReauthentication(c oauth.ContinuationCommand) error {
	previous := p.input.Grant.Source
	current, err := sessionpg.OriginalSessionFields(c.ReauthenticatedSelection.Session)
	if err != nil || c.Request.AccountSelection.Reauthentication == nil {
		return oauth.ErrAccessDenied
	}
	p.input.SelectedPreviousSource = previous
	p.input.Grant.Source = current
	p.selectedFresh = &selectedFreshCustody{c.ReauthenticatedSelection, c.Request.AccountSelection.Reauthentication.CSRF}
	return nil
}

func (p *phase) requireSelectedReauthentication(ctx context.Context, w kernel.Work) error {
	if !selectedAgeZero(p.input.Request) && p.input.SelectedPreviousSource == nil && p.selectedFresh == nil {
		return nil
	}
	fresh := p.selectedFresh
	if !p.store.selectedImmediateFreshness || fresh == nil || p.input.Authentication == nil || p.input.Authentication.Requirement != oauth.OIDCAuthenticationCurrent {
		return identity.ForbiddenError{}
	}
	old, err := sessionpg.OriginalSessionFromFields(p.input.Grant.Tenant, p.input.Grant.User, p.input.SelectedPreviousSource)
	actual, e := sessionpg.OriginalSessionFields(fresh.observation.Session)
	selected, selectionErr := sessionpg.OriginalSessionFields(p.accountSelection.selection.SelectedSession())
	if err != nil || e != nil || selectionErr != nil || !sameJSON(actual, p.input.Grant.Source) || !sameJSON(selected, p.input.SelectedPreviousSource) || validateFreshSource(old, fresh.observation, p.input.Grant.CreatedAt) != nil {
		return identity.ForbiddenError{}
	}
	now, err := w.DatabaseTime(ctx)
	if err != nil || fresh.observation.ValidateAt(now) != nil {
		return identity.ForbiddenError{}
	}
	// Admission expectations name B, but Work's original actor remains A.
	binding := p.input.Binding
	binding.ActorID = identity.ActorID(binding.UserID)
	directory, credential, policy, err := sessionpg.OriginalSessionAdmission(p.store.config.Session.Profile, fresh.observation.Session, binding)
	if err != nil {
		return err
	}
	if err := w.RequireActiveDirectoryAuthority(ctx, p, directory); err != nil {
		return err
	}
	if _, err := w.RequireActiveCredential(ctx, p, credential); err != nil {
		return err
	}
	if err := w.RequireActiveUserAuthorization(ctx, p, policy); err != nil {
		return err
	}
	if err := sessionpg.RequireSession(ctx, w, p.store.config.Session.Repository, fresh.observation.Session); err != nil {
		return err
	}
	for _, key := range p.store.config.CSRFKeys {
		if fresh.observation.Session.CSRFState().Check(session.CSRFBinding{TenantID: p.input.Grant.Tenant, SessionID: p.sessionID(fresh.observation.Session), SessionVersion: p.sessionVersion(fresh.observation.Session)}, fresh.csrf, key) == nil {
			return sessionpg.RequireCSRF(ctx, w, p.store.config.Session.Repository, fresh.observation.Session, fresh.csrf, key)
		}
	}
	return identity.ForbiddenError{}
}
