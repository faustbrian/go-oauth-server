package oauthpostgres

import (
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	oauth "github.com/faustbrian/go-oauth-server"
	database "github.com/faustbrian/go-postgres"
	"github.com/faustbrian/go-secret-envelope/v2/adapters/keyring"
)

// NewPairwiseAccountSelectionStore additionally selects registered pairwise
// subjects for genuine native account choice. Only an unbound pending grant
// may acquire its selected user's existing sector mapping in the original Work.
// It neither replaces mappings nor changes ordinary pairwise authorization.
func NewPairwiseAccountSelectionStore(pool *database.Pool, config Config, keys *keyring.Provider, accounts *sessionpg.AccountSetExecutor) (*Store, error) {
	s, err := NewAccountSelectionStore(pool, config, keys, accounts)
	if err != nil {
		return nil, err
	}
	s.pairwiseAccountSelection = true
	return s, nil
}

// NewPairwiseAccountSelectionBearerUserInfoStore combines the existing managed
// confidential pairwise bearer UserInfo profile with actual native selection.
// Subject policy, key readiness, both member cookies and original Work remain
// authoritative. No new claim, session or selection authority is introduced.
func NewPairwiseAccountSelectionBearerUserInfoStore(pool *database.Pool, config Config, keys *keyring.Provider, accounts *sessionpg.AccountSetExecutor) (*Store, error) {
	if accounts == nil || !accounts.OAuthAccountSelectionMatches(pool, config.Session, config.Protocol.Issuer.String()) {
		return nil, oauth.ErrInvalidRequest
	}
	s, err := NewPairwiseBearerUserInfoStore(pool, config, keys)
	if err != nil {
		return nil, err
	}
	s.accountSelection, s.pairwiseAccountSelection = accounts, true
	return s, nil
}

func (s *Store) accountSelectionSubjectAllowed(client oauth.Client) bool {
	return client.SubjectRegistration == nil || s.pairwiseAccountSelection && pairwiseClient(client)
}

func (p *phase) pairwiseSelection() bool {
	return p.store.pairwiseAccountSelection && p.input.Request.Prompt == "select_account" && pairwiseClient(p.client)
}

func (p *phase) deferredPairwiseBinding() bool {
	return p.pairwiseSelection() && p.input.Transition == createInteraction
}

func (p *phase) selectedPairwiseBinding() bool {
	return p.pairwiseSelection() && p.input.Transition == approveInteraction && p.input.SelectedOriginalUser != "" && p.input.SubjectCandidate != nil
}

func (s *Store) unboundPairwiseSelectionArtifact(a artifactRecord) bool {
	return s.pairwiseAccountSelection && a.Kind == oauth.TokenContinuation && a.Payload.Request.Prompt == "select_account" && a.Payload.AccountSelection != "" && s.admitsSelectedAge(a.Payload.Request) && (a.Grant.Version == 1 || s.declinedPairwiseSelection(a))
}

func (s *Store) declinedPairwiseSelection(a artifactRecord) bool {
	// This is routing for authenticated preparation recovery only. Native
	// decline consumes the continuation and revokes v1 without binding anyone;
	// approval has an active v2 grant and must always load its actual mapping.
	return s.pairwiseAccountSelection && a.Kind == oauth.TokenContinuation && a.Payload.Request.Prompt == "select_account" && a.Payload.AccountSelection != "" && s.admitsSelectedAge(a.Payload.Request) && a.State == "consumed" && a.GrantState == "revoked" && a.Grant.Version == 2
}
