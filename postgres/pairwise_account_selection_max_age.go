package oauthpostgres

import (
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	database "github.com/faustbrian/go-postgres"
	"github.com/faustbrian/go-secret-envelope/v2/adapters/keyring"
)

// NewPairwiseMaxAgeAccountSelectionStore composes the existing selected-age
// owner with registered pairwise account choice. Current B retains its original
// authentication until its proof-derived deadline; expired B requires genuine
// same-account B2 under original A custody. Stable subject binding remains late
// in the original Work. Immediate and absent age keep their existing semantics.
func NewPairwiseMaxAgeAccountSelectionStore(pool *database.Pool, config Config, keys *keyring.Provider, accounts *sessionpg.AccountSetExecutor) (*Store, error) {
	s, err := NewMaxAgeAccountSelectionStore(pool, config, keys, accounts)
	if err == nil {
		s.pairwiseAccountSelection = true
	}
	return s, err
}

// NewPairwiseMaxAgeAccountSelectionBearerUserInfoStore selects the same age
// policy with the existing confidential pairwise bearer UserInfo owner. It adds
// no derivation, claims, account, session or continuation authority.
func NewPairwiseMaxAgeAccountSelectionBearerUserInfoStore(pool *database.Pool, config Config, keys *keyring.Provider, accounts *sessionpg.AccountSetExecutor) (*Store, error) {
	s, err := NewPairwiseAccountSelectionBearerUserInfoStore(pool, config, keys, accounts)
	if err == nil {
		s.selectedImmediateFreshness, s.selectedMaximumAge = true, true
	}
	return s, err
}
