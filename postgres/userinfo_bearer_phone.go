package oauthpostgres

import (
	database "github.com/faustbrian/go-postgres"
	"github.com/faustbrian/go-secret-envelope/v2/adapters/keyring"
)

// NewPhoneBearerUserInfoStore selects default-subject managed confidential
// Basic clients with exactly openid and phone. Install UserInfoBearerMigrationSource
// and compose the phone-enabled OIDC child. Only native verified phone custody
// supplies claims; narrower openid grants disclose only the subject. Construction
// performs no IO, adds no locators to old tokens and borrows pool/keyring ownership
// under the same concurrent-call contract as NewBearerUserInfoStore.
func NewPhoneBearerUserInfoStore(pool *database.Pool, c Config, keys *keyring.Provider) (*Store, error) {
	return newBearerUserInfoStore(pool, c, keys, bearerUserInfoPhone)
}
