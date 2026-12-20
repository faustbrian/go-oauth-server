package devicepostgres

import (
	"context"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
	oauth "github.com/faustbrian/go-oauth-server"
	postgres "github.com/faustbrian/go-oauth-server/postgres"
)

// ExecuteDeviceForConsent explicitly selects existing-consent prebinding. The
// actual native owner derives consent from the current authenticated session,
// client and exact scopes. Issuance remains pending and never creates consent.
func (d *Store) ExecuteDeviceForConsent(ctx context.Context, e oauth.DeviceExecution, source oauth.DeviceSessionProjection) (out oauth.DeviceResult, err error) {
	defer func() {
		if recover() != nil {
			out = oauth.DeviceResult{Completion: oauth.Completion{Outcome: identity.CommitOutcomeUnknown, CommandID: out.Completion.CommandID}}
			err = oauth.ErrUnavailable
		}
	}()
	ctx, stop, err := d.bounded(ctx)
	if err != nil {
		return out, err
	}
	defer stop()
	if e.Policy != d.config.Policy || e.Action != oauth.DeviceIssue || !postgres.DeviceText(e.Network, 128) {
		return out, oauth.ErrInvalidRequest
	}
	observed, err := d.core.ObserveDeviceReview(ctx, source, session.CSRFToken{}, "", false)
	if err != nil {
		return out, err
	}
	out, err = d.issue(ctx, e, &postgres.DeviceReview{Projection: source, Observed: observed}, d.core.ExecuteConsentIssuance)
	if err != nil {
		return out, err
	}
	if _, err := d.core.ObserveDeviceReview(ctx, source, session.CSRFToken{}, "", false); err != nil {
		return oauth.DeviceResult{Completion: out.Completion}, err
	}
	return out, nil
}
