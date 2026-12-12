package oauthpostgres

import (
	"context"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/apikey"
	oauth "github.com/faustbrian/go-oauth-server"
)

// ModernOrganizationAPIKeyExchangeEnabled reports this immutable Store's exact
// modern organization-source selection without IO. The owner is configured by
// NewOrganizationAPIKeyExchangeStore, never chosen by a request or Basic caller.
// It grants no issuance or readiness and cannot select the USER transport.
func (s *Store) ModernOrganizationAPIKeyExchangeEnabled() bool {
	if s == nil || s.organizationAPIKeyID == "" || s.config.APIKeyExchange == nil || s.config.Protocol.APIKeyExchange == nil || s.config.Protocol.APIKeyExchange.LegacySHA256 {
		return false
	}
	source := s.config.APIKeyExchange
	profile := source.Configuration.Spec()
	return source.Source != nil && profile.Algorithm == apikey.AlgorithmModernHMACSHA256 && profile.State == apikey.ConfigurationActive
}

// ModernOrganizationAPIKeyExchangeRecoveryEnabled reports the selected native
// request-key and organization owner capability without touching PostgreSQL.
func (s *Store) ModernOrganizationAPIKeyExchangeRecoveryEnabled() bool {
	return s.ModernOrganizationAPIKeyExchangeEnabled() && s.modernKeyedExchange
}

// ExchangeModernOrganizationAPIKeyAccessKeyed resolves the authenticated exact
// operation key before verification or execution, through the existing native
// coordinator and recovery owners. A replay cannot disclose a credential or
// adopt another command. The source's real organization fence still governs
// every fresh issuance; historical recovery never recreates current authority.
func (s *Store) ExchangeModernOrganizationAPIKeyAccessKeyed(ctx context.Context, command oauth.TokenCommand, key identity.IdempotencyKey) (oauth.TokenResult, error) {
	if command.Request.CommandID != "" || key == (identity.IdempotencyKey{}) {
		return oauth.TokenResult{}, oauth.ErrInvalidRequest
	}
	if !s.ModernOrganizationAPIKeyExchangeRecoveryEnabled() {
		return oauth.TokenResult{}, oauth.ErrUnsupportedGrant
	}
	return s.token(ctx, command, &key)
}
