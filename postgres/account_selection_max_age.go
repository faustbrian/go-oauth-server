package oauthpostgres

import (
	identity "github.com/faustbrian/go-identity"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	oauth "github.com/faustbrian/go-oauth-server"
	database "github.com/faustbrian/go-postgres"
	"github.com/faustbrian/go-secret-envelope/v2/adapters/keyring"
)

// NewMaxAgeAccountSelectionStore adds default-subject positive max_age to the
// immediate-freshness owner. Current enrolled B needs no new authentication;
// expired B requires genuine same-account B2 under the original A command.
func NewMaxAgeAccountSelectionStore(pool *database.Pool, config Config, keys *keyring.Provider, accounts *sessionpg.AccountSetExecutor) (*Store, error) {
	s, err := NewFreshAccountSelectionStore(pool, config, keys, accounts)
	if err == nil {
		s.selectedMaximumAge = true
	}
	return s, err
}

// NewPublicMaxAgeAccountSelectionBearerUserInfoStore composes the same bounded
// selected-age owner with existing managed-public bearer UserInfo.
func NewPublicMaxAgeAccountSelectionBearerUserInfoStore(pool *database.Pool, config Config, keys *keyring.Provider, accounts *sessionpg.AccountSetExecutor) (*Store, error) {
	s, err := NewPublicFreshAccountSelectionBearerUserInfoStore(pool, config, keys, accounts)
	if err == nil {
		s.selectedMaximumAge = true
	}
	return s, err
}

func selectedPositiveAge(request oauth.AuthorizationRequest) bool {
	return request.Prompt == "select_account" && request.MaxAge != nil && *request.MaxAge > 0
}

// A selected retry can only replace an actually classified noncommitted age
// attempt. A's original custody and the same committed B1 choice remain bound;
// genuine B2 is checked again inside the existing preparation-start Work.
func (p *phase) continuationReauthenticationSource() bool {
	if p.input.SelectedOriginalUser == "" {
		return p.input.PreviousSource != nil
	}
	return p.store.selectedMaximumAge && selectedPositiveAge(p.input.Request) && p.input.PreviousSource == nil &&
		p.input.Binding.SchemaID == identity.OAuthAccountSelectionContinuationOperation().SchemaID &&
		p.input.SelectedPreviousSource != nil && p.selectedFresh != nil && p.accountSelection != nil && !p.accountSelection.initial
}
