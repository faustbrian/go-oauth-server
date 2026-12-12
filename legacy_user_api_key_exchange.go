package oauthserver

import (
	"context"

	identity "github.com/faustbrian/go-identity"
)

// LegacyUserAPIKeyExchangeEnabled reports explicit bare SHA-256 USER-source
// selection by both protocol policy and the owning store. It performs no
// authentication or authority IO and establishes no issuance or readiness proof.
// Modern and organization sources remain separately selected.
func (s *Service) LegacyUserAPIKeyExchangeEnabled() bool {
	if s == nil || s.config.APIKeyExchange == nil || !s.config.APIKeyExchange.LegacySHA256 {
		return false
	}
	selected, ok := s.deps.Store.(interface{ LegacyUserAPIKeyExchangeEnabled() bool })
	return ok && !nilDependency(selected) && selected.LegacyUserAPIKeyExchangeEnabled()
}

// ExchangeLegacyUserAPIKeyAccess accepts only the selected legacy USER key or
// its opaque access descendants from configured Basic clients. It reuses Token's
// authentication, native lineage and current authority without enabling modern,
// organization, human, workload or other grant profiles.
func (s *Service) ExchangeLegacyUserAPIKeyAccess(ctx context.Context, request TokenRequest) (TokenResult, error) {
	return s.token(ctx, request, legacyUserAPIKeyExchangeOnly)
}

type keyedLegacyUserAPIKeyExchangeStore interface {
	LegacyUserAPIKeyExchangeRecoveryEnabled() bool
	ExchangeLegacyUserAPIKeyAccessKeyed(context.Context, TokenCommand, identity.IdempotencyKey) (TokenResult, error)
}

// LegacyUserAPIKeyExchangeRecoveryEnabled reports whether the selected native
// legacy USER owner binds caller operation keys to original issuance. It makes
// no authority read and does not establish service readiness.
func (s *Service) LegacyUserAPIKeyExchangeRecoveryEnabled() bool {
	if !s.LegacyUserAPIKeyExchangeEnabled() {
		return false
	}
	owner, ok := s.deps.Store.(keyedLegacyUserAPIKeyExchangeStore)
	return ok && !nilDependency(owner) && owner.LegacyUserAPIKeyExchangeRecoveryEnabled()
}

// ExchangeLegacyUserAPIKeyAccessKeyed binds an operation key to the exact
// authenticated request through the native request-key owner. Repeat the same
// request and key after uncertainty, never supply a CommandID. Committed replays
// return only original durability metadata, never another credential.
func (s *Service) ExchangeLegacyUserAPIKeyAccessKeyed(ctx context.Context, request TokenRequest, key identity.IdempotencyKey) (TokenResult, error) {
	if request.CommandID != "" || key == (identity.IdempotencyKey{}) {
		return TokenResult{}, ErrInvalidRequest
	}
	if !s.LegacyUserAPIKeyExchangeRecoveryEnabled() {
		return TokenResult{}, ErrUnsupportedGrant
	}
	return s.tokenWithRequestKey(ctx, request, legacyUserAPIKeyExchangeOnly, &key)
}
