package oauthpostgres

import (
	"context"
	"errors"

	authority "github.com/faustbrian/go-authorization/v3/postgres"
	oauth "github.com/faustbrian/go-oauth-server"
)

// CheckModernUserAPIKeyExchangeClient checks the selected modern USER source,
// configured Basic client and its current native authority epoch. It is a
// bounded, read-only installation check: an absent epoch requires explicit
// BootstrapAPIKeyExchangeClient, and a withdrawn epoch is never adopted.
// It authenticates no caller, verifies no API key and grants no token authority.
// Legacy, organization and workload profiles remain separate. The borrowed
// Store and its dependencies must outlive the call; concurrent calls are safe.
// Unselected profiles or client classes return ErrInvalidRequest, unknown
// clients return ErrInvalidClient, absent/withdrawn epochs return ErrAccessDenied
// and native read failures return ErrUnavailable. Context errors are preserved.
func (s *Store) CheckModernUserAPIKeyExchangeClient(ctx context.Context, clientID string) error {
	ctx, stop, err := s.bounded(ctx)
	if err != nil {
		return err
	}
	defer stop()
	if !s.ModernUserAPIKeyExchangeEnabled() {
		return oauth.ErrInvalidRequest
	}
	client, err := s.CurrentClient(ctx, clientID)
	if err != nil {
		return err
	}
	if !s.apiKeyExchangeSelected(client) {
		return oauth.ErrInvalidRequest
	}
	err = s.apiKeyClientAuthority(ctx, client)
	if errors.Is(err, authority.ErrAuthorityDenied) {
		err = oauth.ErrAccessDenied
	}
	return publicError(ctx, err, oauth.ErrAccessDenied)
}
