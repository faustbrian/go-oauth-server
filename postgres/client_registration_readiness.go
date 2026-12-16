package oauthpostgres

import (
	"context"

	oauth "github.com/faustbrian/go-oauth-server"
)

// CheckDynamicRegistrationReadiness checks the selected RFC7591 profile's
// provisioned initial-token custody under the exact configured issuer,
// environment, owner, tenant, audience, version and immutable policy. The
// existing native reader requires expiry to be future under database time and
// the configured clock. Missing, malformed, mismatched, expired or unselected
// custody returns ErrAccessDenied; native storage failures return ErrUnavailable.
// Context errors are preserved and the configured maximum duration bounds IO.
//
// This read-only startup check neither provisions nor consumes custody and
// returns no credential or client projection. A consumed but unexpired exact
// row remains provisioned: readiness must not turn a successful registration
// into issuer-wide unhealthiness. DynamicRegister independently denies that
// consumed token, so readiness grants no renewed registration authority.
// Borrowed Store dependencies must outlive the call; concurrent calls are safe.
func (s *Store) CheckDynamicRegistrationReadiness(ctx context.Context, initialAccessToken string) error {
	ctx, stop, err := s.bounded(ctx)
	if err != nil {
		return err
	}
	defer stop()
	_, _, err = s.registrationToken(ctx, initialAccessToken)
	return publicError(ctx, err, oauth.ErrAccessDenied)
}
