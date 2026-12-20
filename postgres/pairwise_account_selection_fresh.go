package oauthpostgres

import (
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	database "github.com/faustbrian/go-postgres"
	"github.com/faustbrian/go-secret-envelope/v2/adapters/keyring"
)

// NewPairwiseFreshAccountSelectionStore adds explicit max_age=0 to native
// pairwise account selection. The existing immediate-authentication owner
// requires genuine same-account B2 under original A custody; sector mapping
// still binds only after successful native selection in the original Work.
// Positive max_age remains unavailable.
func NewPairwiseFreshAccountSelectionStore(pool *database.Pool, config Config, keys *keyring.Provider, accounts *sessionpg.AccountSetExecutor) (*Store, error) {
	s, err := NewPairwiseAccountSelectionStore(pool, config, keys, accounts)
	if err == nil {
		s.selectedImmediateFreshness = true
	}
	return s, err
}

// NewPairwiseFreshAccountSelectionBearerUserInfoStore selects the same exact
// native profile with existing confidential pairwise bearer UserInfo. It does
// not add claims, derivation, account or session authority.
func NewPairwiseFreshAccountSelectionBearerUserInfoStore(pool *database.Pool, config Config, keys *keyring.Provider, accounts *sessionpg.AccountSetExecutor) (*Store, error) {
	s, err := NewPairwiseAccountSelectionBearerUserInfoStore(pool, config, keys, accounts)
	if err == nil {
		s.selectedImmediateFreshness = true
	}
	return s, err
}
