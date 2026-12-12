package oauthserver

import (
	"context"

	identity "github.com/faustbrian/go-identity"
)

// ModernOrganizationAPIKeyExchangeEnabled reports explicit modern organization
// source selection by the owning store. The configured organization is separate
// from the Basic caller, tenant and key actor; no human subject is inferred.
// This performs no authority IO and establishes no issuance or readiness proof.
func (s *Service) ModernOrganizationAPIKeyExchangeEnabled() bool {
	if s == nil || s.config.APIKeyExchange == nil || s.config.APIKeyExchange.LegacySHA256 {
		return false
	}
	selected, ok := s.deps.Store.(interface{ ModernOrganizationAPIKeyExchangeEnabled() bool })
	return ok && !nilDependency(selected) && selected.ModernOrganizationAPIKeyExchangeEnabled()
}

// ExchangeModernOrganizationAPIKeyAccess accepts only the selected organization
// key or its opaque access descendants from configured Basic clients. Existing
// authentication, current native owners, narrowed audience/scopes and lineage
// remain authoritative; USER, human, workload and legacy profiles are excluded.
func (s *Service) ExchangeModernOrganizationAPIKeyAccess(ctx context.Context, request TokenRequest) (TokenResult, error) {
	return s.token(ctx, request, modernOrganizationAPIKeyExchangeOnly)
}

type keyedModernOrganizationAPIKeyExchangeStore interface {
	ModernOrganizationAPIKeyExchangeRecoveryEnabled() bool
	ExchangeModernOrganizationAPIKeyAccessKeyed(context.Context, TokenCommand, identity.IdempotencyKey) (TokenResult, error)
}

// ModernOrganizationAPIKeyExchangeRecoveryEnabled reports whether the selected
// native organization owner binds caller operation keys to original issuance.
// It makes no authority read and does not establish service readiness.
func (s *Service) ModernOrganizationAPIKeyExchangeRecoveryEnabled() bool {
	if !s.ModernOrganizationAPIKeyExchangeEnabled() {
		return false
	}
	owner, ok := s.deps.Store.(keyedModernOrganizationAPIKeyExchangeStore)
	return ok && !nilDependency(owner) && owner.ModernOrganizationAPIKeyExchangeRecoveryEnabled()
}

// ExchangeModernOrganizationAPIKeyAccessKeyed binds an operation key to the
// exact authenticated request using the native request-key owner. Repeat the
// same request and key after uncertainty, never supply a CommandID. Committed
// replays return only original durability metadata, never another credential.
func (s *Service) ExchangeModernOrganizationAPIKeyAccessKeyed(ctx context.Context, request TokenRequest, key identity.IdempotencyKey) (TokenResult, error) {
	if request.CommandID != "" || key == (identity.IdempotencyKey{}) {
		return TokenResult{}, ErrInvalidRequest
	}
	if !s.ModernOrganizationAPIKeyExchangeRecoveryEnabled() {
		return TokenResult{}, ErrUnsupportedGrant
	}
	return s.tokenWithRequestKey(ctx, request, modernOrganizationAPIKeyExchangeOnly, &key)
}
