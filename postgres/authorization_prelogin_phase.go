package oauthpostgres

import (
	"context"
	"time"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	oauth "github.com/faustbrian/go-oauth-server"
)

type authorizationPreloginPhase struct {
	context oauth.VerifiedAuthorizationContext
	cookie  session.Token
	flow    session.PreAuthTransaction
}

func (p *phase) captureAuthorizationPrelogin(ctx context.Context, c oauth.AuthorizationPreloginContinuationCommand) error {
	bound, err := c.Prelogin.Context.Bindings()
	if err != nil || bound.TenantID != p.input.Grant.Tenant || !sameJSON(bound.Request, p.input.Request) {
		return oauth.ErrAccessDenied
	}
	scope, err := p.store.authorizationPreloginScope(p.input.Request, p.client)
	if err != nil || scope != bound.Scope {
		return oauth.ErrAccessDenied
	}
	flow, err := sessionpg.ReadOAuthAuthorizationPreAuth(ctx, p.store.pool.Raw(), p.store.config.Session.Repository, bound.TenantID, bound.FlowID, bound.Scope)
	if err != nil {
		return publicError(ctx, err, oauth.ErrAccessDenied)
	}
	input, err := p.store.authorizationPreloginRecord(bound, flow, c.Prelogin.Cookie, c.Prelogin.Context.KeyID(), p.store.now())
	if err != nil {
		return err
	}
	p.input.AuthorizationPrelogin = &input
	p.prelogin = &authorizationPreloginPhase{context: c.Prelogin.Context, cookie: c.Prelogin.Cookie, flow: flow}
	p.csrf = c.CSRF
	return p.checkAuthorizationPreloginDeadline(p.store.now())
}

func (p *phase) validateAuthorizationPreloginInput() error {
	i := p.input.AuthorizationPrelogin
	if i == nil {
		if p.prelogin != nil {
			return oauth.ErrInvalidRequest
		}
		return nil
	}
	if p.store == nil || p.store.prelogin == nil || p.input.Transition != createInteraction ||
		p.input.SilentConsent != nil || p.input.Request.Prompt == "none" || p.input.Request.Prompt == "select_account" ||
		p.input.SelectedOriginalUser != "" || p.input.Grant.Workload != nil || p.input.Grant.APIKeySource != nil ||
		p.input.Binding.OperationID != session.OAuthAuthorizationPreAuthAction || p.input.Binding.RecordID != string(p.input.Binding.CommandID) ||
		!boundedText(i.SigningKeyID, 128) || i.CookieKeyVersion == 0 || i.CookieSum == ([32]byte{}) ||
		i.IssuedAt.Nanosecond() != 0 || i.ExpiresAt.Nanosecond() != 0 || i.ExpiresAt.Sub(i.IssuedAt) != 5*time.Minute {
		return oauth.ErrInvalidRequest
	}
	if _, err := identity.ParsePreAuthTransactionID(string(i.FlowID)); err != nil {
		return oauth.ErrInvalidRequest
	}
	return nil
}

func (p *phase) checkAuthorizationPreloginDeadline(now time.Time) error {
	i := p.input.AuthorizationPrelogin
	if i == nil {
		return nil
	}
	if p.prelogin == nil || p.store == nil || p.store.prelogin == nil {
		return identity.ForbiddenError{}
	}
	started := p.prelogin.context.ReadStartedAt()
	local := p.store.now()
	if started.IsZero() || local.Before(started) || !now.Before(i.ExpiresAt) || !local.Before(i.ExpiresAt) ||
		!now.Before(started.Add(p.store.config.Protocol.MaximumDuration)) || !local.Before(started.Add(p.store.config.Protocol.MaximumDuration)) {
		return identity.ForbiddenError{}
	}
	return nil
}

func (p *phase) checkAuthorizationPrelogin(ctx context.Context, w kernel.Work) error {
	i := p.input.AuthorizationPrelogin
	if i == nil && p.prelogin == nil {
		return nil
	}
	if i == nil || p.prelogin == nil || p.validateAuthorizationPreloginInput() != nil {
		return identity.ForbiddenError{}
	}
	bound, err := p.prelogin.context.Bindings()
	if err != nil || !sameJSON(bound.Request, p.input.Request) || bound.Scope.ClientID != p.client.ID || bound.Scope.ClientVersion != p.client.Version {
		return identity.ForbiddenError{}
	}
	now, err := w.DatabaseTime(ctx)
	if err != nil {
		return err
	}
	original, err := p.store.authorizationPreloginRecord(bound, p.prelogin.flow, p.prelogin.cookie, p.prelogin.context.KeyID(), now)
	if err != nil || original != *i || p.checkAuthorizationPreloginDeadline(now) != nil {
		return identity.ForbiddenError{}
	}
	if !p.applied {
		if err := sessionpg.RequireOAuthAuthorizationPreAuth(ctx, w, p.store.config.Session.Repository, p.prelogin.flow, bound.Scope); err != nil {
			return err
		}
	}
	// This is the existing published-key/retained-expiry fence. A live context
	// cannot retire before its reserved expiry; compromise is serialized with
	// this same Work, not accepted from an earlier unlocked verification read.
	if err := p.store.requireSessionAccessSigning(ctx, w, i.ExpiresAt, i.SigningKeyID); err != nil {
		return err
	}
	originalSession, err := sessionpg.OriginalSessionFromFields(p.input.Grant.Tenant, p.input.Grant.User, p.input.Grant.Source)
	if err != nil {
		return err
	}
	for _, key := range p.store.config.CSRFKeys {
		binding := session.CSRFBinding{TenantID: p.input.Grant.Tenant, SessionID: p.sessionID(originalSession), SessionVersion: p.sessionVersion(originalSession)}
		if originalSession.CSRFState().Check(binding, p.csrf, key) == nil {
			return sessionpg.RequireCSRF(ctx, w, p.store.config.Session.Repository, originalSession, p.csrf, key)
		}
	}
	return identity.ForbiddenError{}
}

func (p *phase) authorizationPreloginUse(w kernel.Work) (sessionpg.PreAuthUse, session.OAuthAuthorizationPreAuthScope, error) {
	if p.input.AuthorizationPrelogin == nil || p.prelogin == nil || p.validateAuthorizationPreloginInput() != nil {
		return sessionpg.PreAuthUse{}, session.OAuthAuthorizationPreAuthScope{}, identity.ForbiddenError{}
	}
	bound, err := p.prelogin.context.Bindings()
	if err != nil {
		return sessionpg.PreAuthUse{}, session.OAuthAuthorizationPreAuthScope{}, err
	}
	binding, fingerprint, generation, err := w.FeatureCommandIdentity(p)
	if err != nil || binding != p.input.Binding {
		return sessionpg.PreAuthUse{}, session.OAuthAuthorizationPreAuthScope{}, identity.ForbiddenError{}
	}
	return sessionpg.PreAuthUse{Command: binding, Fingerprint: fingerprint, Generation: generation}, bound.Scope, nil
}

func (p *phase) reserveAuthorizationPrelogin(ctx context.Context, w kernel.Work) error {
	if p.input.AuthorizationPrelogin == nil && p.prelogin == nil {
		return nil
	}
	use, scope, err := p.authorizationPreloginUse(w)
	if err != nil {
		return err
	}
	return sessionpg.ReserveOAuthAuthorizationPreAuth(ctx, w, p.store.config.Session.Repository, p.prelogin.flow, scope, use)
}

func (p *phase) finalizeAuthorizationPrelogin(ctx context.Context, w kernel.Work) error {
	if p.input.AuthorizationPrelogin == nil && p.prelogin == nil {
		return nil
	}
	use, scope, err := p.authorizationPreloginUse(w)
	if err != nil {
		return err
	}
	return sessionpg.FinalizeOAuthAuthorizationPreAuth(ctx, w, p.store.config.Session.Repository, p.prelogin.flow, scope, use)
}
