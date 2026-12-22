package oauthserver

import (
	"errors"
	"strings"
)

// ErrMissingResourceToken reports that a protected request carried no access
// token at all. Verify never returns it: the transport that found no bearer
// credential passes it to ResourceChallenge, so the challenge omits an error
// code as RFC 6750 section 3.1 requires.
var ErrMissingResourceToken = errors.New("oauthserver: missing resource token")

// ProtectedResourceMetadataPath is the RFC 9728 well-known path a resource
// serves its metadata at, relative to its path-free origin.
const ProtectedResourceMetadataPath = "/.well-known/oauth-protected-resource"

// ResourceChallenge is the HTTP denial for one failed protected request:
// Status is 401 or 403 and WWWAuthenticate is the complete header value.
type ResourceChallenge struct {
	Status          int
	WWWAuthenticate string
}

// ResourceChallenge maps a protected request's failure to its Bearer
// challenge, without IO. err is ErrMissingResourceToken when no token was
// presented, or the error Verify returned; demanded is the scope the request
// asked Verify for. The challenge carries resource_metadata pointing at this
// verifier's RFC 9728 document (RFC 9728 section 5), built from the same
// canonical resource the document publishes. The private session-access
// verifier publishes no document, so its challenges are plain Bearer.
//
//   - ErrMissingResourceToken: 401 with no error code.
//   - ErrInvalidResourceToken: 401 with error="invalid_token".
//   - ErrInvalidScope: 403 with error="insufficient_scope" and the demanded
//     scope, when it is in the verifier's catalog; otherwise no scope.
//
// Any other error, including unavailability and context errors, returns false:
// the request failed for a reason the client cannot fix by authenticating,
// and the caller answers it as unavailable without a challenge.
func (v *ResourceVerifier) ResourceChallenge(err error, demanded string) (ResourceChallenge, bool) {
	if v == nil {
		return ResourceChallenge{}, false
	}
	var status int
	var params []string
	switch {
	case errors.Is(err, ErrMissingResourceToken):
		status = 401
	case errors.Is(err, ErrInvalidResourceToken):
		status, params = 401, []string{`error="invalid_token"`}
	case errors.Is(err, ErrInvalidScope):
		status, params = 403, []string{`error="insufficient_scope"`}
		// Only a catalog scope is echoed: catalog values are validated tokens
		// that need no quoting, and an arbitrary request value is never copied
		// into the header.
		if v.config.Scopes.Contains(demanded) && !strings.ContainsAny(demanded, "\"\\") {
			params = append(params, `scope="`+demanded+`"`)
		}
	default:
		return ResourceChallenge{}, false
	}
	if !v.privateSessionAccess {
		// The resource is a validated canonical origin with no quote,
		// backslash or path, so it is safe inside a quoted-string.
		params = append([]string{`resource_metadata="` + v.config.Resource + ProtectedResourceMetadataPath + `"`}, params...)
	}
	header := "Bearer"
	if len(params) != 0 {
		header += " " + strings.Join(params, ", ")
	}
	return ResourceChallenge{Status: status, WWWAuthenticate: header}, true
}
