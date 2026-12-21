package oauthserver

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
)

const authorizationContextPurpose compactPurpose = "golib-oauth-authorize+jwt"

// The published session OAuth pre-auth purpose and operation catalog fix five
// minutes. This is the original transaction lifetime, never a resumed TTL.
const authorizationPreloginTTL = 5 * time.Minute

// AuthorizationContext is reveal-once signed custody for one original OAuth
// pre-auth transaction. It is not an ID/access token, session or replay owner.
// Only known native commitment plus the original cookie permits its delivery.
type AuthorizationContext struct{ custody *tokenState }

func (t AuthorizationContext) Reveal() (string, error) { return (Token{state: t.custody}).Reveal() }
func (AuthorizationContext) Format(f fmt.State, _ rune) {
	_, _ = f.Write([]byte("oauthserver.AuthorizationContext(redacted)"))
}
func (AuthorizationContext) MarshalJSON() ([]byte, error) { return nil, ErrInvalidRequest }
func (AuthorizationContext) MarshalText() ([]byte, error) { return nil, ErrInvalidRequest }

// AuthorizationContextBindings preserves the complete request and original
// transaction identity. Scope is structural, not current client authority.
// NumericDate expiry rounds down within the original native lifetime.
type AuthorizationContextBindings struct {
	TenantID            identity.TenantID
	FlowID              identity.PreAuthTransactionID
	Scope               session.OAuthAuthorizationPreAuthScope
	Request             AuthorizationRequest
	IssuedAt, ExpiresAt time.Time
}

func (AuthorizationContextBindings) Format(f fmt.State, _ rune) {
	_, _ = f.Write([]byte("oauthserver.AuthorizationContextBindings(redacted)"))
}
func (AuthorizationContextBindings) MarshalJSON() ([]byte, error) { return nil, ErrInvalidRequest }
func (AuthorizationContextBindings) MarshalText() ([]byte, error) { return nil, ErrInvalidRequest }

type authorizationContextClaims struct {
	Issuer        string                        `json:"iss"`
	Audience      string                        `json:"aud"`
	Environment   string                        `json:"environment"`
	TenantID      identity.TenantID             `json:"tenant"`
	FlowID        identity.PreAuthTransactionID `json:"flow"`
	ClientVersion uint64                        `json:"client_version"`
	IssuedAt      int64                         `json:"iat"`
	ExpiresAt     int64                         `json:"exp"`
	Request       AuthorizationRequest          `json:"request"`
}

// AuthorizationPreloginScope validates the existing code/S256 request syntax
// and commits every typed field without deciding client/redirect authority.
// The original OAuth owner must separately check current registered policy.
// Fixed response type code and challenge method S256 are part of the framing.
func AuthorizationPreloginScope(issuer Issuer, environment string, clientVersion uint64, request AuthorizationRequest) (session.OAuthAuthorizationPreAuthScope, error) {
	if _, err := authorizationContextRequest(request); err != nil {
		return session.OAuthAuthorizationPreAuthScope{}, err
	}
	wire, err := json.Marshal(struct {
		ResponseType    string
		ChallengeMethod string
		Request         AuthorizationRequest
	}{"code", "S256", request})
	if err != nil {
		return session.OAuthAuthorizationPreAuthScope{}, ErrInvalidRequest
	}
	scope := session.OAuthAuthorizationPreAuthScope{Issuer: issuer.String(), Environment: environment, ClientID: request.ClientID,
		ClientVersion: clientVersion, RedirectURI: request.RedirectURI, RequestDigest: sha256.Sum256(wire)}
	if scope.Validate() != nil {
		return session.OAuthAuthorizationPreAuthScope{}, ErrInvalidRequest
	}
	return scope, nil
}

func authorizationContextRequest(r AuthorizationRequest) (AuthorizationRequest, error) {
	if !visible(r.ClientID, 128) || !validRedirect(r.RedirectURI) || !optionalVisible(r.State, 1024) ||
		!opaque32(r.CodeChallenge) || !validOrigin(r.Resource) || !optionalVisible(r.Nonce, 256) || len(r.Prompt) > 32 {
		return AuthorizationRequest{}, ErrInvalidRequest
	}
	scopes, err := validatedScopes(r.Scopes)
	if err != nil || !slices.Equal(scopes, r.Scopes) {
		return AuthorizationRequest{}, ErrInvalidScope
	}
	values := url.Values{"response_type": {"code"}, "client_id": {r.ClientID}, "redirect_uri": {r.RedirectURI},
		"scope": {strings.Join(scopes, " ")}, "code_challenge": {r.CodeChallenge}, "code_challenge_method": {"S256"}, "resource": {r.Resource}}
	if r.State != "" {
		values.Set("state", r.State)
	}
	if r.Nonce != "" {
		values.Set("nonce", r.Nonce)
	}
	if r.Prompt != "" {
		values.Set("prompt", r.Prompt)
	}
	if r.MaxAge != nil {
		values.Set("max_age", strconv.FormatUint(uint64(*r.MaxAge), 10))
	}
	parsed, err := ParseAuthorizationQueryWithOIDC(values.Encode())
	if err != nil || !sameAuthorizationRequest(parsed, r) {
		return AuthorizationRequest{}, ErrInvalidRequest
	}
	return parsed, nil
}

func (c authorizationContextClaims) bindings() (AuthorizationContextBindings, error) {
	issuer, err := NewIssuer(c.Issuer)
	if err != nil || c.Audience != c.Issuer+"/oauth2/authorize" || !identifier(string(c.TenantID)) ||
		c.IssuedAt < 1 || c.ExpiresAt <= c.IssuedAt || c.ExpiresAt-c.IssuedAt != int64(authorizationPreloginTTL/time.Second) || time.Unix(c.ExpiresAt, 0).UTC().Year() > 9999 {
		return AuthorizationContextBindings{}, ErrInvalidRequest
	}
	if _, err := identity.ParsePreAuthTransactionID(string(c.FlowID)); err != nil {
		return AuthorizationContextBindings{}, ErrInvalidRequest
	}
	scope, err := AuthorizationPreloginScope(issuer, c.Environment, c.ClientVersion, c.Request)
	if err != nil {
		return AuthorizationContextBindings{}, err
	}
	return AuthorizationContextBindings{TenantID: c.TenantID, FlowID: c.FlowID, Scope: scope, Request: c.Request.snapshot(),
		IssuedAt: time.Unix(c.IssuedAt, 0).UTC(), ExpiresAt: time.Unix(c.ExpiresAt, 0).UTC()}, nil
}

// VerifiedAuthorizationContext seals only the original signed envelope and its
// complete closed request. Native consumers still require the actual original
// flow cookie, current client/request policy and the sole atomic consumption.
type VerifiedAuthorizationContext struct {
	proof    VerifiedCompact
	bindings AuthorizationContextBindings
}

// Bindings returns an independent copy of the complete original request. A
// signature is not cookie possession, current policy or active flow state.
func (v VerifiedAuthorizationContext) Bindings() (AuthorizationContextBindings, error) {
	if v.proof.KeyID() == "" {
		return AuthorizationContextBindings{}, ErrAccessDenied
	}
	owned := v.bindings
	owned.Request = owned.Request.snapshot()
	return owned, nil
}

// KeyID returns the exact verified signing-key identifier for native fencing.
func (v VerifiedAuthorizationContext) KeyID() string { return v.proof.KeyID() }

// ReadStartedAt preserves the signing-key authority read start without renewing
// it during policy checks, row-lock waits or continuation completion.
func (v VerifiedAuthorizationContext) ReadStartedAt() time.Time { return v.proof.ReadStartedAt() }
func (VerifiedAuthorizationContext) Format(f fmt.State, _ rune) {
	_, _ = f.Write([]byte("oauthserver.VerifiedAuthorizationContext(redacted)"))
}
func (VerifiedAuthorizationContext) MarshalJSON() ([]byte, error) { return nil, ErrInvalidRequest }
func (VerifiedAuthorizationContext) MarshalText() ([]byte, error) { return nil, ErrInvalidRequest }

// VerifyAuthorizationContext uses the existing purpose-separated signing and
// current verification-key owner. It accepts no ID token or private access JWT.
// It proves no active flow, cookie, current client or one-time transition.
func (s *SigningService) VerifyAuthorizationContext(ctx context.Context, wire string) (VerifiedAuthorizationContext, error) {
	proof, err := s.verifyCompact(ctx, wire, authorizationContextPurpose)
	if err != nil {
		return VerifiedAuthorizationContext{}, err
	}
	payload := proof.Payload()
	var claims authorizationContextClaims
	if json.Unmarshal(payload, &claims) != nil {
		return VerifiedAuthorizationContext{}, ErrAccessDenied
	}
	canonical, err := json.Marshal(claims)
	if err != nil || !bytes.Equal(canonical, payload) {
		return VerifiedAuthorizationContext{}, ErrAccessDenied
	}
	bindings, err := claims.bindings()
	if err != nil {
		return VerifiedAuthorizationContext{}, ErrAccessDenied
	}
	return VerifiedAuthorizationContext{proof: proof, bindings: bindings}, nil
}

func authorizationClaims(scope session.OAuthAuthorizationPreAuthScope, tenant identity.TenantID, flow identity.PreAuthTransactionID, issued, expires time.Time, request AuthorizationRequest) authorizationContextClaims {
	return authorizationContextClaims{Issuer: scope.Issuer, Audience: scope.Issuer + "/oauth2/authorize", Environment: scope.Environment,
		TenantID: tenant, FlowID: flow, ClientVersion: scope.ClientVersion, IssuedAt: issued.Unix(), ExpiresAt: expires.Unix(), Request: request.snapshot()}
}
