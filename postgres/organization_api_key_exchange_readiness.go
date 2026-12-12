package oauthpostgres

import (
	"context"
	"errors"

	authority "github.com/faustbrian/go-authorization/v3/postgres"
	oauth "github.com/faustbrian/go-oauth-server"
)

// CheckModernOrganizationAPIKeyExchangeClient checks only the explicitly
// selected modern organization source and configured Basic client's current
// native authority epoch. It is a bounded, read-only installation check; absent
// epochs require explicit BootstrapAPIKeyExchangeClient and withdrawn epochs
// are never adopted. It authenticates no caller, verifies no key or organization
// authority, fabricates no actor and grants no token authority. The selected
// native owners must outlive the Store; concurrent calls are safe. Unselected
// sources/client classes return ErrInvalidRequest, unknown clients return
// ErrInvalidClient, absent/withdrawn epochs return ErrAccessDenied and native
// read failures return ErrUnavailable. Context errors are preserved.
func (s *Store) CheckModernOrganizationAPIKeyExchangeClient(ctx context.Context, clientID string) error {
	ctx, stop, err := s.bounded(ctx)
	if err != nil {
		return err
	}
	defer stop()
	if !s.ModernOrganizationAPIKeyExchangeEnabled() {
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
