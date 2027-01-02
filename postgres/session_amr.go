package oauthpostgres

import (
	"github.com/faustbrian/go-identity/session"
	oauth "github.com/faustbrian/go-oauth-server"
	"github.com/faustbrian/go-oauth-server/internal/mfafactor"
)

// sessionAMR returns the RFC 8176 methods a grant's original session
// completed, for its ID token: none for a single-factor password session, so
// the claim stays exactly pwd, and the closed sorted set for a password/MFA
// session. A TOTP or OTP code is otp; a security key is hwk. Any other second
// factor is refused, since this issuer admits no other MFA session.
func sessionAMR(original session.Session) ([]string, error) {
	factor := original.MFAAuthentication()
	if factor == (session.MFAAuthentication{}) {
		return nil, nil
	}
	spec, err := factor.Bindings()
	if err != nil {
		return nil, oauth.ErrAccessDenied
	}
	if !mfafactor.Admitted(spec.Method) {
		return nil, oauth.ErrAccessDenied
	}
	// Each admitted method maps to its methods on purpose: a method admitted
	// later stays refused here until its AMR is added, rather than claiming otp.
	switch spec.Method {
	case "totp", "otp":
		return []string{"mfa", "otp", "pwd"}, nil
	case "security-key":
		return []string{"hwk", "mfa", "pwd"}, nil
	default:
		return nil, oauth.ErrAccessDenied
	}
}
