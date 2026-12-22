package oauthserver

import "context"

// SessionAccessResourceReader is the trusted primary reader for the private
// session JWT profile. It must authenticate that exact JOSE purpose, match its
// durable issuance and all current authority, and retain the original
// verification window. It must not fall back to another token format.
type SessionAccessResourceReader interface {
	ReadSessionAccessResource(context.Context, string) (ResourceAccessProjection, error)
}

type sessionAccessResourceAdapter struct{ reader SessionAccessResourceReader }

func (a sessionAccessResourceAdapter) ReadResourceAccess(ctx context.Context, wire string) (ResourceAccessProjection, error) {
	return a.reader.ReadSessionAccessResource(ctx, wire)
}

// NewSessionAccessResourceVerifier selects only the private session JWT
// profile. It reuses the bounded principal and positive cache without changing
// the ordinary opaque verifier's wire limit or reader. The supplied native
// reader owns all signature and current-authority checks.
func NewSessionAccessResourceVerifier(c ResourceVerificationConfig, r SessionAccessResourceReader) (*ResourceVerifier, error) {
	if nilDependency(r) {
		return nil, ErrInvalidRequest
	}
	v, err := newResourceVerifier(c, sessionAccessResourceAdapter{reader: r}, maximumCompactJWTBytes)
	if err != nil {
		return nil, err
	}
	// Session access tokens come from the private exchange, not from the
	// configured authorization server, so this verifier publishes no RFC 9728
	// metadata that would send clients there.
	v.privateSessionAccess = true
	return v, nil
}

// NewSessionAccessHumanMembershipResourceVerifier selects the private session
// JWT profile with exact selected-human membership verification. Its native
// reader must authenticate the private JOSE purpose, durable issuance and
// current membership; this selector changes only both resource admission limits
// to the existing compact JWT bound. Ordinary opaque membership verification
// and all original evidence deadlines remain unchanged.
func NewSessionAccessHumanMembershipResourceVerifier(c HumanMembershipResourceVerificationConfig, r HumanMembershipResourceAccessReader) (*HumanMembershipResourceVerifier, error) {
	return newHumanMembershipResourceVerifier(c, r, maximumCompactJWTBytes)
}
