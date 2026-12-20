package oauthpostgres

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/netip"

	auth "github.com/faustbrian/go-authentication/v2"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	oauth "github.com/faustbrian/go-oauth-server"
	database "github.com/faustbrian/go-postgres"
	envelope "github.com/faustbrian/go-secret-envelope/v2"
	"github.com/faustbrian/go-secret-envelope/v2/adapters/keyring"
)

// NewAccountSelectionStore opts into the exact ordinary password/default-subject
// profile with the actual native account-set owner on the same primary. It does
// not install an alternative selection service, receipt journal or workflow.
func NewAccountSelectionStore(pool *database.Pool, config Config, keys *keyring.Provider, accounts *sessionpg.AccountSetExecutor) (*Store, error) {
	if accounts == nil || !accounts.OAuthAccountSelectionMatches(pool, config.Session, config.Protocol.Issuer.String()) {
		return nil, oauth.ErrInvalidRequest
	}
	s, err := NewStore(pool, config, keys)
	if err != nil {
		return nil, err
	}
	s.accountSelection = accounts
	return s, nil
}

// NewPublicAccountSelectionBearerUserInfoStore composes the same selected
// native account handoff with the existing managed-public bearer UserInfo
// profile. No claims, client authority or signing/history owner is replaced.
func NewPublicAccountSelectionBearerUserInfoStore(pool *database.Pool, config Config, keys *keyring.Provider, accounts *sessionpg.AccountSetExecutor) (*Store, error) {
	if accounts == nil || !accounts.OAuthAccountSelectionMatches(pool, config.Session, config.Protocol.Issuer.String()) {
		return nil, oauth.ErrInvalidRequest
	}
	s, err := NewPublicBearerUserInfoStore(pool, config, keys)
	if err != nil {
		return nil, err
	}
	s.accountSelection = accounts
	return s, nil
}

type accountSelectionCustody struct {
	Key            [32]byte
	Locator        sessionpg.OAuthAccountSelectionLocator
	OriginalUser   identity.UserID
	OriginalSource []identity.FeatureField
}

// Metadata authenticated by the existing encrypted coordinator preparation.
// Restoration for recovery can declare it but cannot recreate the opaque
// session-owner handoff or enter an executing Work.
type accountSelectionSource struct {
	OriginalCommandID           identity.CommandID
	Source                      identity.CommandBinding
	BeforeVersion, AfterVersion uint64
	RequestFingerprint          [32]byte
}

type accountSelectionPhase struct {
	context   sessionpg.OAuthAccountSelectionContext
	selection sessionpg.OAuthAccountSelection
	initial   bool
}

func accountSelectionFingerprint(request oauth.AuthorizationRequest) ([32]byte, error) {
	wire, err := json.Marshal(request)
	if err != nil {
		return [32]byte{}, err
	}
	return sha256.Sum256(wire), nil
}

func (s *Store) accountSelectionAAD(g grantRecord, request oauth.AuthorizationRequest) (envelope.Context, error) {
	fp, err := accountSelectionFingerprint(request)
	if err != nil {
		return envelope.Context{}, err
	}
	return envelope.NewContext(map[string]string{"profile": "oauth-account-selection-v1", "configuration": base64.RawURLEncoding.EncodeToString(s.identity[:]), "command": g.ID, "tenant": string(g.Tenant), "client": g.ClientID, "request": base64.RawURLEncoding.EncodeToString(fp[:])})
}

func accountSelectionGet(tenant identity.TenantID, bearer auth.BearerCredential) (session.GetRequest, error) {
	token, err := session.ParseToken(bearer.Token())
	if err != nil {
		return session.GetRequest{}, oauth.ErrAccessDenied
	}
	credential, err := session.NewCredential(session.CredentialCookie, token)
	return session.GetRequest{TenantID: tenant, Credential: credential}, err
}

func (p *phase) captureAccountSelection(ctx context.Context, browser *oauth.AccountSelectionBrowser) error {
	if p.input.Request.Prompt != "select_account" {
		if browser != nil {
			return oauth.ErrAccessDenied
		}
		return nil
	}
	if browser == nil || p.store.accountSelection == nil || !p.store.admitsSelectedAge(p.input.Request) || !p.store.accountSelectionSubjectAllowed(p.client) || p.input.SubjectCandidate != nil && !p.pairwiseSelection() {
		return oauth.ErrAccessDenied
	}
	network, err := netip.ParseAddr(p.input.Network)
	if err != nil {
		return oauth.ErrAccessDenied
	}
	get, err := accountSelectionGet(p.input.Grant.Tenant, p.browser)
	if err != nil {
		return err
	}
	locator, err := p.store.accountSelection.CaptureOAuthAccountSelection(ctx, sessionpg.AccountSetBrowser{Scope: browser.Scope, Credential: browser.Credential, Network: network}, get)
	if err != nil {
		return oauth.ErrAccessDenied
	}
	var custody accountSelectionCustody
	custody.Locator = locator
	custody.OriginalUser, custody.OriginalSource = p.input.Grant.User, p.input.Grant.Source
	if _, err := rand.Read(custody.Key[:]); err != nil {
		return oauth.ErrUnavailable
	}
	defer clear(custody.Key[:])
	aad, err := p.store.accountSelectionAAD(p.input.Grant, p.input.Request)
	if err != nil {
		return err
	}
	plain, err := json.Marshal(custody)
	if err != nil {
		return err
	}
	defer clear(plain)
	sealed, err := p.store.crypto.Encrypt(ctx, envelope.EncryptRequest{Plaintext: plain, Context: aad, KeyReference: p.store.config.ActiveEnvelopeKeyID})
	if err != nil {
		return oauth.ErrUnavailable
	}
	wire, err := sealed.MarshalBinary()
	if err != nil {
		return oauth.ErrUnavailable
	}
	p.input.AccountSelection = base64.RawURLEncoding.EncodeToString(wire)
	p.accountSelection = &accountSelectionPhase{initial: true, context: sessionpg.OAuthAccountSelectionContext{Original: p.observation.Session, Locator: locator}}
	return nil
}

func (s *Store) openAccountSelection(ctx context.Context, target artifactRecord) (sessionpg.OAuthAccountSelectionContext, error) {
	if s.accountSelection == nil || target.Payload.Request.Prompt != "select_account" || !s.admitsSelectedAge(target.Payload.Request) || target.Payload.AccountSelection == "" || target.Grant.Subject != nil && (!s.pairwiseAccountSelection || target.Grant.Version <= 1) {
		return sessionpg.OAuthAccountSelectionContext{}, oauth.ErrAccessDenied
	}
	aad, err := s.accountSelectionAAD(target.Grant, target.Payload.Request)
	if err != nil {
		return sessionpg.OAuthAccountSelectionContext{}, err
	}
	wire, err := base64.RawURLEncoding.DecodeString(target.Payload.AccountSelection)
	if err != nil || len(wire) > 16384 {
		return sessionpg.OAuthAccountSelectionContext{}, oauth.ErrAccessDenied
	}
	sealed, err := envelope.ParseEnvelope(wire)
	if err != nil {
		return sessionpg.OAuthAccountSelectionContext{}, oauth.ErrAccessDenied
	}
	plain, err := s.crypto.Decrypt(ctx, envelope.DecryptRequest{Envelope: sealed, Context: aad})
	if err != nil {
		return sessionpg.OAuthAccountSelectionContext{}, oauth.ErrAccessDenied
	}
	defer clear(plain)
	var custody accountSelectionCustody
	if decodeJSON(plain, &custody) != nil || custody.Key == ([32]byte{}) {
		return sessionpg.OAuthAccountSelectionContext{}, oauth.ErrAccessDenied
	}
	defer clear(custody.Key[:])
	original, err := sessionpg.OriginalSessionFromFields(target.Grant.Tenant, custody.OriginalUser, custody.OriginalSource)
	if err != nil {
		return sessionpg.OAuthAccountSelectionContext{}, oauth.ErrAccessDenied
	}
	id, err := identity.ParseCommandID(target.Grant.ID)
	if err != nil {
		return sessionpg.OAuthAccountSelectionContext{}, oauth.ErrAccessDenied
	}
	fp, err := accountSelectionFingerprint(target.Payload.Request)
	if err != nil {
		return sessionpg.OAuthAccountSelectionContext{}, err
	}
	return sessionpg.OAuthAccountSelectionContext{OriginalCommandID: id, RequestFingerprint: fp, SelectionKey: custody.Key, Original: original, Locator: custody.Locator, ExpiresAt: target.ExpiresAt}, nil
}

func (s *Store) selectAccount(ctx context.Context, c oauth.ContinuationCommand, target artifactRecord) (*accountSelectionPhase, error) {
	choice := c.Request.AccountSelection
	if choice == nil || !c.Request.Approve || target.Payload.Request.Prompt != "select_account" || c.SelectedSession.ValidateAt(s.now()) != nil || s.accountSelection == nil || !s.accountSelectionSubjectAllowed(c.Client) || target.Grant.Version != 1 || target.Grant.ConsentID != "" {
		return nil, oauth.ErrAccessDenied
	}
	if target.Grant.ClientVersion != c.Client.Version || target.Grant.ClientFingerprint != clientFingerprint(c.Client) {
		return nil, oauth.ErrAccessDenied
	}
	original, err := sessionpg.OriginalSessionFields(c.Session.Session)
	if err != nil || !sameJSON(original, target.Grant.Source) {
		return nil, oauth.ErrAccessDenied
	}
	context, err := s.openAccountSelection(ctx, target)
	if err != nil {
		return nil, err
	}
	defer clear(context.SelectionKey[:])
	current, err := accountSelectionGet(target.Grant.Tenant, c.Request.Session)
	if err != nil {
		return nil, err
	}
	selected, err := accountSelectionGet(target.Grant.Tenant, choice.TargetSession)
	if err != nil {
		return nil, err
	}
	network, err := netip.ParseAddr(c.Request.Network)
	if err != nil {
		return nil, oauth.ErrAccessDenied
	}
	handoff, err := s.accountSelection.SelectOAuthAccount(ctx, context, sessionpg.SelectAccountSetRequest{
		Browser:   sessionpg.AccountSetBrowser{Scope: choice.Browser.Scope, Credential: choice.Browser.Credential, Network: network},
		Current:   sessionpg.AccountSetMemberRequest{Session: current, CSRF: c.Request.CSRF},
		Target:    sessionpg.AccountSetMemberRequest{Session: selected, CSRF: choice.TargetCSRF},
		Selection: session.SelectActiveRequest{TargetSessionID: choice.TargetSessionID},
	})
	if err != nil {
		return nil, accountSelectionFailure(err)
	}
	actual, err := sessionpg.OriginalSessionFields(handoff.SelectedSession())
	wanted, e := sessionpg.OriginalSessionFields(c.SelectedSession.Session)
	if err != nil || e != nil || !sameJSON(actual, wanted) {
		return nil, oauth.ErrAccessDenied
	}
	return &accountSelectionPhase{context: context, selection: handoff}, nil
}

func accountSelectionFailure(err error) error {
	var forbidden identity.ForbiddenError
	var conflict identity.ConflictError
	if errors.As(err, &forbidden) || errors.As(err, &conflict) || errors.Is(err, session.ErrSessionSetForbidden) || errors.Is(err, session.ErrSessionSetConflict) || errors.Is(err, session.ErrCSRFDenied) || errors.Is(err, session.ErrInvalidInput) {
		return oauth.ErrAccessDenied
	}
	// This command has not entered OAuth Work. A source uncertainty cannot be
	// reported as an unknown OAuth commit or grant retry permission. Retain the
	// original continuation and resolve only the same actual source key.
	return oauth.ErrUnavailable
}

func (p *phase) OAuthAccountSelectionScope() (kernel.OAuthAccountSelectionScope, bool) {
	if p.metadataRecovery && p.input.SelectionSource != nil && p.input.SelectedOriginalUser != "" {
		s := p.input.SelectionSource
		return kernel.OAuthAccountSelectionScope{OriginalCommandID: s.OriginalCommandID, Source: s.Source, BeforeVersion: s.BeforeVersion, AfterVersion: s.AfterVersion, RequestFingerprint: s.RequestFingerprint}, true
	}
	if p.accountSelection == nil || p.accountSelection.initial || p.input.Transition != approveInteraction {
		return kernel.OAuthAccountSelectionScope{}, false
	}
	return p.accountSelection.selection.Scope(), true
}

func (p *phase) requireAccountSelection(ctx context.Context, w kernel.Work) error {
	selected := p.accountSelection
	if selected == nil || p.store.accountSelection == nil {
		return identity.ForbiddenError{}
	}
	if selected.initial {
		if p.input.Transition != createInteraction || p.input.Request.Prompt != "select_account" || p.input.AccountSelection == "" {
			return identity.ForbiddenError{}
		}
		return p.store.accountSelection.RequireOAuthAccountSelectionOrigin(ctx, w, p, selected.context.Locator, selected.context.Original)
	}
	if p.input.Transition != approveInteraction || p.input.SelectedOriginalUser == "" || p.input.PreviousSource != nil || p.input.Grant.Subject != nil || p.input.Binding.ActorID != identity.ActorID(p.input.SelectedOriginalUser) || p.input.Binding.UserID != p.input.Grant.User || p.input.Request.Prompt != "select_account" {
		return identity.ForbiddenError{}
	}
	if err := p.store.accountSelection.RequireOAuthAccountSelection(ctx, w, p, selected.context, selected.selection); err != nil {
		return err
	}
	return p.requireSelectedReauthentication(ctx, w)
}

func (p *phase) accountSelectionGrantUser(final bool) identity.UserID {
	if p.input.SelectedOriginalUser != "" && !(final && p.applied) {
		return p.input.SelectedOriginalUser
	}
	return p.input.Grant.User
}
