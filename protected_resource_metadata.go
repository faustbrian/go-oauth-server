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

// ProtectedResourceMetadata returns the RFC 9728 document of the exact policy
// this verifier enforces, without IO. The verifier accepts access tokens of
// one configured client issued by the configured authorization server, so the
// document describes that single-client resource: resource is the canonical
// resource origin, authorization_servers is the issuer and scopes_supported is
// the sorted OAuth scope catalog. Both origins carry no path, so the well-known
// location is unambiguous. The private session-access verifier returns
// ErrInvalidRequest, because its tokens do not come from that authorization
// server. A done context keeps its error. Concurrent calls are safe.
func (v *ResourceVerifier) ProtectedResourceMetadata(ctx context.Context, _ ProtectedResourceMetadataRequest) (ProtectedResourceMetadataResult, error) {
	if v == nil || v.privateSessionAccess || ctx == nil {
		return ProtectedResourceMetadataResult{}, ErrInvalidRequest
	}
	if err := ctx.Err(); err != nil {
		return ProtectedResourceMetadataResult{}, err
	}
	scopes := v.config.Scopes.Scopes()
	if len(scopes) == 0 || !slices.IsSorted(scopes) {
		return ProtectedResourceMetadataResult{}, ErrInvalidRequest
	}
	return ProtectedResourceMetadataResult{Metadata: ProtectedResourceMetadata{
		Resource:               v.config.Resource,
		AuthorizationServers:   []string{v.config.Issuer.String()},
		ScopesSupported:        scopes,
		BearerMethodsSupported: []string{"header"},
	}}, nil
}
