package oauthserver

import (
	"context"
	"fmt"
	"slices"
)

// ProtectedResourceMetadataRequest selects the RFC 9728 document of one
// configured protected resource. It accepts no resource, issuer, host or scope
// override: the document is fixed by the resource's verification policy.
type ProtectedResourceMetadataRequest struct{}

// ProtectedResourceMetadata is a caller-owned nonsecret RFC 9728 projection.
// Resource and AuthorizationServers are the exact configured origins that
// access-token verification enforces; ScopesSupported is that verifier's
// sorted scope catalog. Only the Authorization header bearer method is
// supported. Each call returns independently owned slices.
type ProtectedResourceMetadata struct {
	Resource               string   `json:"resource"`
	AuthorizationServers   []string `json:"authorization_servers"`
	ScopesSupported        []string `json:"scopes_supported"`
	BearerMethodsSupported []string `json:"bearer_methods_supported"`
}

// ProtectedResourceMetadataResult carries the document on success only.
type ProtectedResourceMetadataResult struct{ Metadata ProtectedResourceMetadata }

func (ProtectedResourceMetadataResult) Format(f fmt.State, _ rune) {
	_, _ = f.Write([]byte("ProtectedResourceMetadataResult"))
}

// ProtectedResourceMetadata projects the RFC 9728 document from validated
// verification policy, without IO, so the published metadata and token
// audience/resource/scope enforcement come from one value. Invalid policy
// returns ErrInvalidRequest and zero metadata; a done context keeps its error.
// The configured resource and issuer are origins with no path, so the
// well-known location is unambiguous. Concurrent calls are safe.
func (c ResourceVerificationConfig) ProtectedResourceMetadata(ctx context.Context, _ ProtectedResourceMetadataRequest) (ProtectedResourceMetadataResult, error) {
	if ctx == nil {
		return ProtectedResourceMetadataResult{}, ErrInvalidRequest
	}
	if err := ctx.Err(); err != nil {
		return ProtectedResourceMetadataResult{}, err
	}
	owned, err := c.Validated()
	if err != nil {
		return ProtectedResourceMetadataResult{}, ErrInvalidRequest
	}
	scopes := owned.Scopes.Scopes()
	if len(scopes) == 0 || !slices.IsSorted(scopes) {
		return ProtectedResourceMetadataResult{}, ErrInvalidRequest
	}
	return ProtectedResourceMetadataResult{Metadata: ProtectedResourceMetadata{
		Resource:               owned.Resource,
		AuthorizationServers:   []string{owned.Issuer.String()},
		ScopesSupported:        scopes,
		BearerMethodsSupported: []string{"header"},
	}}, nil
}

// ProtectedResourceMetadata returns the RFC 9728 document of the exact policy
// this verifier enforces. It reads no access token or storage.
func (v *ResourceVerifier) ProtectedResourceMetadata(ctx context.Context, r ProtectedResourceMetadataRequest) (ProtectedResourceMetadataResult, error) {
	if v == nil {
		return ProtectedResourceMetadataResult{}, ErrInvalidRequest
	}
	return v.config.ProtectedResourceMetadata(ctx, r)
}
