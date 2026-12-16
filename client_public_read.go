package oauthserver

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	auth "github.com/faustbrian/go-authentication/v2"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
)

// ClientGetPublicRequest borrows browser session custody for one managed client
// in the exact configured tenant. It grants no management authority and requires
// neither CSRF nor sensitive-change freshness. Static and pre-login client reads
// are not selected. The browser credential must remain alive until return.
type ClientGetPublicRequest struct {
	TenantID identity.TenantID
	Session  auth.BearerCredential
	ClientID string
}

func (ClientGetPublicRequest) Format(f fmt.State, _ rune) {
	_, _ = f.Write([]byte("ClientGetPublicRequest(redacted)"))
}
func (ClientGetPublicRequest) MarshalJSON() ([]byte, error) { return nil, ErrInvalidRequest }
func (ClientGetPublicRequest) MarshalText() ([]byte, error) { return nil, ErrInvalidRequest }

// PublicClientProjection is the complete public metadata allowlist: the canonical
// client identifier and actual OAuth registration class. Public=false identifies
// a confidential client, not absence. No owner, version, resource, redirect,
// scope, authentication method, subject policy or credential is disclosed.
// This result is metadata only, never authentication or an authorization lease.
type PublicClientProjection struct {
	ClientID string `json:"client_id"`
	Public   bool   `json:"public"`
}

// ClientGetPublicResult contains one safe current registration projection.
// Its zero value is returned on every failed read and grants no authority.
type ClientGetPublicResult struct {
	Client PublicClientProjection `json:"client"`
}

// CurrentPublicClientRegistry is the optional read-only native authority for
// authenticated public client metadata, distinct from credential-bearing protocol
// lookup. Implementations read current primary registration/status within their
// immutable issuer/environment/owner/tenant envelope, without loading credentials.
// Unknown, disabled and policy-withheld registrations return ErrInvalidClient;
// corruption and unavailable authority remain errors. No positive cache, static
// fallback, flow/session state or client authentication is permitted.
type CurrentPublicClientRegistry interface {
	CurrentPublicClient(context.Context, string) (Client, error)
}

// ClientGetPublic authenticates an ordinary current user through the existing
// cookie-session owner and reads its configured managed registration authority.
// It performs no client authentication or owner/admin authorization, creates no
// session or flow state, and never resets original session validity or freshness.
// Unknown and disabled clients both return ErrInvalidClient. Failed, expired or
// unavailable authority returns a zero result; context failures retain their
// classification. Calls are bounded by Config.MaximumDuration and the caller.
func (s *Service) ClientGetPublic(ctx context.Context, r ClientGetPublicRequest) (out ClientGetPublicResult, err error) {
	defer func() {
		if recover() != nil {
			out, err = ClientGetPublicResult{}, ErrUnavailable
		}
	}()
	ctx, stop, err := s.bounded(ctx)
	if err != nil {
		return out, err
	}
	defer stop()

	policy := s.config.ManagedClients
	if policy == nil || r.TenantID != policy.TenantID {
		return out, ErrAccessDenied
	}
	if !strings.HasPrefix(r.ClientID, ManagedClientPrefix) {
		return out, ErrInvalidRequest
	}
	if _, err := identity.ParseSubjectID(strings.TrimPrefix(r.ClientID, ManagedClientPrefix)); err != nil {
		return out, ErrInvalidRequest
	}
	token, err := session.ParseToken(r.Session.Token())
	if err != nil {
		return out, ErrInvalidRequest
	}
	credential, err := session.NewCredential(session.CredentialCookie, token)
	if err != nil {
		return out, ErrInvalidRequest
	}

	observed, err := s.deps.Sessions.Get(ctx, session.GetRequest{TenantID: r.TenantID, Credential: credential})
	if err != nil || ctx.Err() != nil {
		return out, publicClientReadError(ctx, err)
	}
	if observed.ValidateAt(s.config.Clock.Now()) != nil {
		return out, ErrAccessDenied
	}
	bindings, err := observed.Session.Bindings()
	if err != nil || bindings.TenantID != r.TenantID || bindings.Authentication.Kind == session.AuthenticationAnonymous {
		return out, ErrAccessDenied
	}
	// SessionService.Get owns closed method/current-authority admission, including
	// unknown and pending denial. A password/factor gate here would wrongly
	// exclude accepted OTP, magic-link and explicitly selected trusted-device users.
	registry, ok := s.deps.Clients.(CurrentPublicClientRegistry)
	if !ok || nilDependency(registry) {
		return out, ErrUnavailable
	}
	client, err := registry.CurrentPublicClient(ctx, r.ClientID)
	if err != nil || ctx.Err() != nil {
		return out, publicClientReadError(ctx, err)
	}
	if observed.ValidateAt(s.config.Clock.Now()) != nil {
		return out, ErrAccessDenied
	}
	client, err = s.publicClientRegistration(client, r.ClientID)
	if err != nil {
		return out, err
	}
	return ClientGetPublicResult{Client: PublicClientProjection{ClientID: client.ID, Public: client.Public}}, nil
}

func (s *Service) publicClientRegistration(client Client, id string) (Client, error) {
	client, err := ValidateClient(client)
	policy := s.config.ManagedClients
	if err != nil || client.ID != id || client.Owner != policy.Owner || client.Resource != s.config.Resource {
		return Client{}, ErrInvalidClient
	}
	if client.Workload != nil {
		if !policy.AllowsWorkloadRegistration(client.Public, client.DeviceAuthorization, client.Scopes, client.Workload) {
			return Client{}, ErrInvalidClient
		}
		return client, nil
	}
	if !policy.AllowsRegistration(client.Public, client.DeviceAuthorization, client.Scopes, client.SubjectRegistration) {
		return Client{}, ErrInvalidClient
	}
	for _, redirect := range client.Redirects {
		if !slices.Contains(policy.Redirects, redirect) {
			return Client{}, ErrInvalidClient
		}
	}
	for _, redirect := range client.PostLogoutRedirects {
		if !slices.Contains(policy.PostLogoutRedirects, redirect) {
			return Client{}, ErrInvalidClient
		}
	}
	return client, nil
}

func publicClientReadError(ctx context.Context, err error) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if errors.Is(err, context.Canceled) {
		return context.Canceled
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return context.DeadlineExceeded
	}
	return operationError(ctx, err)
}
