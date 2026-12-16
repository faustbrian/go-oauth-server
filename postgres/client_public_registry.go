package oauthpostgres

import (
	"context"
	"errors"
	"strconv"
	"strings"

	identity "github.com/faustbrian/go-identity"
	oauth "github.com/faustbrian/go-oauth-server"
	"github.com/jackc/pgx/v5"
)

// CurrentPublicClient reads managed registration/status from the configured
// primary issuer/environment/owner/tenant envelope without loading credentials.
// It authenticates neither a user nor a client. Unknown, deleted and currently
// policy-withheld registrations return ErrInvalidClient; damaged storage and
// unavailable authority do not masquerade as absence. Static clients are never
// a fallback. Context cancellation and deadlines retain their classification.
func (s *Store) CurrentPublicClient(ctx context.Context, id string) (oauth.Client, error) {
	ctx, stop, err := s.bounded(ctx)
	if err != nil {
		return oauth.Client{}, err
	}
	defer stop()
	policy := s.config.Protocol.ManagedClients
	if policy == nil || !boundedText(id, 128) || !strings.HasPrefix(id, oauth.ManagedClientPrefix) {
		return oauth.Client{}, oauth.ErrInvalidClient
	}
	if _, err := identity.ParseSubjectID(strings.TrimPrefix(id, oauth.ManagedClientPrefix)); err != nil {
		return oauth.Client{}, oauth.ErrInvalidClient
	}

	var wire []byte
	var state, version string
	query := `SELECT registration,state,version::text FROM ` + s.schema + `.managed_clients WHERE client_id=$1 AND issuer=$2 AND environment=$3 AND platform_owner=$4 AND tenant_id=$5`
	err = s.pool.Raw().QueryRow(ctx, query, id, s.config.Protocol.Issuer.String(), s.config.Protocol.Environment, policy.Owner.PlatformID(), string(policy.TenantID)).Scan(&wire, &state, &version)
	if ctx.Err() != nil {
		return oauth.Client{}, ctx.Err()
	}
	if errors.Is(err, pgx.ErrNoRows) {
		return oauth.Client{}, oauth.ErrInvalidClient
	}
	if err != nil {
		return oauth.Client{}, publicError(ctx, err, oauth.ErrInvalidClient)
	}
	client, err := s.currentPublicRegistration(wire, state, version, id)
	if ctx.Err() != nil {
		return oauth.Client{}, ctx.Err()
	}
	return client, err
}

func (s *Store) currentPublicRegistration(wire []byte, state, version, id string) (oauth.Client, error) {
	client, err := decodeRegistration(wire)
	if err != nil {
		return oauth.Client{}, oauth.ErrUnavailable
	}
	storedVersion, err := strconv.ParseUint(version, 10, 64)
	if err != nil || storedVersion == 0 {
		return oauth.Client{}, oauth.ErrUnavailable
	}
	if client.ID != id || client.Owner != s.config.Protocol.ManagedClients.Owner || client.Resource != s.config.Protocol.Resource {
		return oauth.Client{}, oauth.ErrUnavailable
	}
	switch state {
	case "active":
		if client.Version != storedVersion {
			return oauth.Client{}, oauth.ErrUnavailable
		}
	case "deleted":
		// The native terminal delete advances the row once without rewriting
		// its registration (client_management.go's mutateClientChange).
		if storedVersion <= client.Version || storedVersion-client.Version != 1 {
			return oauth.Client{}, oauth.ErrUnavailable
		}
	default:
		return oauth.Client{}, oauth.ErrUnavailable
	}
	// Structural authority is checked first: a valid registration excluded by
	// today's trusted policy is absence, not damaged credential-bearing state.
	if state == "deleted" || !s.managedMetadata(client) {
		return oauth.Client{}, oauth.ErrInvalidClient
	}
	return client, nil
}
