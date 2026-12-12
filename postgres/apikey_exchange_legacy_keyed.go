package oauthpostgres

import (
	"context"
	"strconv"
	"strings"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/apikey"
	oauth "github.com/faustbrian/go-oauth-server"
)

// LegacyUserAPIKeyExchangeEnabled reports the immutable, explicitly selected
// verify-only SHA-256 USER source without IO or authority checks. It does not
// enable legacy issuance, organization sources or algorithm fallback.
func (s *Store) LegacyUserAPIKeyExchangeEnabled() bool {
	if s == nil || s.organizationAPIKeyID != "" || s.config.APIKeyExchange == nil || s.config.Protocol.APIKeyExchange == nil || !s.config.Protocol.APIKeyExchange.LegacySHA256 {
		return false
	}
	source := s.config.APIKeyExchange
	profile := source.Configuration.Spec()
	return source.Source != nil && profile.Algorithm == apikey.AlgorithmLegacySHA256V1 && profile.State == apikey.ConfigurationVerifyOnly
}

// LegacyUserAPIKeyExchangeRecoveryEnabled reports the selected native request
// key coordinator and verify-only USER source, without IO or authorization.
func (s *Store) LegacyUserAPIKeyExchangeRecoveryEnabled() bool {
	return s.LegacyUserAPIKeyExchangeEnabled() && s.legacyKeyedExchange
}

// ExchangeLegacyUserAPIKeyAccessKeyed authenticates the current Basic client
// before resolving one exact request intent through the native coordinator.
// Initial bare secrets are 1..4096 unchanged bytes; access descendants retain
// their existing grammar and 2048-byte ceiling. An exact committed retry returns
// only the original command's metadata, never another credential or validity
// window. The caller cannot select a command; all custody is borrowed until the
// bounded call returns. The Store and native source must outlive concurrent use.
func (s *Store) ExchangeLegacyUserAPIKeyAccessKeyed(ctx context.Context, command oauth.TokenCommand, key identity.IdempotencyKey) (oauth.TokenResult, error) {
	if command.Request.CommandID != "" || key == (identity.IdempotencyKey{}) {
		return oauth.TokenResult{}, oauth.ErrInvalidRequest
	}
	if !s.LegacyUserAPIKeyExchangeRecoveryEnabled() {
		return oauth.TokenResult{}, oauth.ErrUnsupportedGrant
	}
	return s.token(ctx, command, &key)
}

func (s *Store) legacyAPIKeyExchangeRequestCommitment(client oauth.Client, r oauth.TokenRequest) [32]byte {
	config := s.config.APIKeyExchange
	spec := config.Configuration.Spec()
	return s.intent("keyed-legacy-user-api-key-exchange-v1", client.ID, strconv.FormatUint(client.Version, 10), config.ClientPolicyNamespace,
		spec.ID, strconv.FormatUint(spec.Revision, 10), spec.Issuer, spec.Environment, spec.Audience,
		r.SubjectTokenType, r.SubjectToken, r.Resource, r.Audience, r.RequestedTokenType, strings.Join(r.Scopes, " "), r.Network,
		strconv.FormatUint(uint64(apikey.OwnerUser), 10), string(config.TenantID), strconv.FormatUint(uint64(spec.Algorithm), 10),
		strconv.FormatUint(uint64(spec.State), 10), strconv.FormatBool(spec.AllowLegacyNoExpiry))
}
