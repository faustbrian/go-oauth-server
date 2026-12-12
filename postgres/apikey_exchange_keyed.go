package oauthpostgres

import (
	"context"
	"errors"
	"strconv"
	"strings"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/apikey"
	kernel "github.com/faustbrian/go-identity/postgres"
	oauth "github.com/faustbrian/go-oauth-server"
)

const userKeyExchangeOperation = "identity.oauth-server.token"

// ModernUserAPIKeyExchangeRecoveryEnabled reports the selected native request
// key and modern USER owner capability without touching PostgreSQL.
func (s *Store) ModernUserAPIKeyExchangeRecoveryEnabled() bool {
	return s.ModernUserAPIKeyExchangeEnabled() && s.modernKeyedExchange
}

// ExchangeModernUserAPIKeyAccessKeyed resolves one authenticated request key
// before any native source verification or grant execution. It cannot adopt a
// caller-chosen command or replace the original command on uncertainty.
func (s *Store) ExchangeModernUserAPIKeyAccessKeyed(ctx context.Context, command oauth.TokenCommand, key identity.IdempotencyKey) (oauth.TokenResult, error) {
	if command.Request.CommandID != "" || key == (identity.IdempotencyKey{}) {
		return oauth.TokenResult{}, oauth.ErrInvalidRequest
	}
	if !s.ModernUserAPIKeyExchangeRecoveryEnabled() {
		return oauth.TokenResult{}, oauth.ErrUnsupportedGrant
	}
	return s.token(ctx, command, &key)
}

// Called only after current, native Basic authentication for this client.
func (s *Store) resolveAPIKeyExchangeRequest(ctx context.Context, client oauth.Client, r oauth.TokenRequest, key identity.IdempotencyKey) (identity.CommandID, error) {
	if r.SubjectTokenType != oauth.APIKeyTokenType && r.SubjectTokenType != oauth.AccessTokenType {
		return "", oauth.ErrInvalidRequest
	}
	legacy := s.LegacyUserAPIKeyExchangeEnabled()
	if legacy && r.SubjectTokenType == oauth.APIKeyTokenType {
		// apikey.ParseLegacySecret owns historical 1..4096 unchanged bytes,
		// including bytes outside the modern printable token grammar.
		if len(r.SubjectToken) == 0 || len(r.SubjectToken) > 4096 {
			return "", oauth.ErrInvalidRequest
		}
	} else if !boundedText(r.SubjectToken, 2048) {
		return "", oauth.ErrInvalidRequest
	}
	config := s.config.APIKeyExchange
	// The transport owns its rate limit and the native operation owns its
	// protected admission. Bind the exact original network and protocol
	// intent without retaining source or client credential material.
	var commitment [32]byte
	if legacy {
		commitment = s.legacyAPIKeyExchangeRequestCommitment(client, r)
	} else {
		commitment = s.modernAPIKeyExchangeRequestCommitment(client, r)
	}
	intent, err := identity.NewRequestIntent([]identity.FeatureField{{Name: "oauth.exchange-intent", Value: identity.FeatureValue{Kind: identity.FeatureBytes, Bytes: commitment[:]}}})
	if err != nil {
		return "", oauth.ErrInvalidRequest
	}
	// Keep the logical client scope stable across configuration revisions. Its
	// authenticated version is in the intent, so an old key cannot allocate
	// a new grant merely because the registration was updated.
	scope := kernel.RequestKeyScope{TenantID: config.TenantID, ActorID: identity.ActorID(client.ID), ActorKind: authorization.SubjectServiceAccount, Method: "POST", RouteID: userKeyExchangeOperation}
	caller := authorization.DecisionContext{
		PolicyRevision: authorization.Revision(s.config.RequestKeys.Policy.PolicyVersion),
		Request: authorization.Request{Tenant: authorization.TenantID(scope.TenantID), Subject: authorization.Subject{Kind: scope.ActorKind, ID: authorization.SubjectID(scope.ActorID)},
			Action: authorization.Action(scope.RouteID), Resource: authorization.Resource{Type: "identity.request-admission", ID: authorization.ResourceID(scope.RouteID)}},
	}
	p := &phase{store: s}
	if err := s.coordinator(p); err != nil {
		return "", err
	}
	original, err := p.coordinator.ResolveRequestKey(ctx, scope, key, intent, caller)
	if err != nil {
		var conflict identity.ConflictError
		var invalid identity.InvalidInputError
		var forbidden identity.ForbiddenError
		switch {
		case errors.As(err, &conflict), errors.As(err, &invalid):
			return "", oauth.ErrInvalidRequest
		case errors.As(err, &forbidden):
			return "", oauth.ErrAccessDenied
		default:
			return "", publicError(ctx, err, oauth.ErrUnavailable)
		}
	}
	return original.CommandID, nil
}

func (s *Store) modernAPIKeyExchangeRequestCommitment(client oauth.Client, r oauth.TokenRequest) [32]byte {
	config := s.config.APIKeyExchange
	spec := config.Configuration.Spec()
	values := []string{"keyed-modern-user-api-key-exchange-v1", client.ID, strconv.FormatUint(client.Version, 10), config.ClientPolicyNamespace,
		spec.ID, strconv.FormatUint(spec.Revision, 10), spec.Issuer, spec.Environment, spec.Audience,
		r.SubjectTokenType, r.SubjectToken, r.Resource, r.Audience, r.RequestedTokenType, strings.Join(r.Scopes, " "), r.Network}
	if s.organizationAPIKeyID != "" {
		// Keep the published USER bytes unchanged. The additive owner profile
		// binds a tagged organization independently of the caller and tenant.
		values[0] = "keyed-modern-organization-api-key-exchange-v1"
		values = append(values, strconv.FormatUint(uint64(apikey.OwnerOrganization), 10), string(config.TenantID), string(s.organizationAPIKeyID))
	}
	return s.intent(values...)
}

func (s *Store) reconcileKeyedAPIKeyExchange(ctx context.Context, client oauth.Client, request oauth.TokenRequest, command identity.CommandID, verification *apikey.VerificationReconcileQuery) (oauth.TokenResult, *phase, error) {
	metadata, err := s.Recover(ctx, RecoveryRequest{OperationID: userKeyExchangeOperation, CommandID: command, ClientID: client.ID,
		ClientAuthentication: request.ClientAuthentication, Token: request.SubjectToken, APIKeyVerification: verification})
	if err == nil && metadata.Outcome == identity.CommitOutcomeNotCommitted {
		err = oauth.ErrInvalidGrant
	}
	return oauth.TokenResult{Outcome: metadata.Outcome, CommandID: command, Replayed: true}, nil, err
}
