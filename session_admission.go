package oauthserver

import (
	authv3 "github.com/faustbrian/go-authentication/v3"
	"github.com/faustbrian/go-identity/session"
	"github.com/faustbrian/go-oauth-server/internal/mfafactor"
)

// browserSessionAdmission reports whether a verified tenant session may act
// at the issuer's browser endpoints: a single-factor password session, or a
// completed password/MFA session whose second factor is TOTP, OTP or a
// security key. Both keep the password as their primary proof. Organization,
// passkey and every other session profile deny. The trusted store must still
// fence the original directory, credential, policy, session and, for an MFA
// session, its original factor in protected Work.
//
// It also reports reauthenticate for a structurally
// genuine password/MFA session completed with a recovery code: a valid
// session that does not meet the factor policy, so the browser must sign in
// again with an enrolled factor rather than be refused outright.
func browserSessionAdmission(record session.Session, spec session.SessionSpec) (admitted, reauthenticate bool) {
	if spec.Authentication.Kind != session.AuthenticationVerified || spec.Authentication.Proof.Method != "password" || spec.Authentication.Proof.Assurance != authv3.AssuranceSingleFactor {
		return false, false
	}
	authority, err := spec.Authority.Bindings()
	if err != nil || authority.Organization.Present || authority.Passkey.Present {
		return false, false
	}
	factor := record.MFAAuthentication()
	if factor == (session.MFAAuthentication{}) {
		return !authority.Factor.Present, false
	}
	mfa, err := factor.Bindings()
	if err != nil || !authority.Factor.Present || spec.Authentication.Proof.Purpose != session.PasswordMFAPrimaryPurpose || string(mfa.PrimaryCommandID) != string(spec.Authentication.Proof.ID) {
		return false, false
	}
	switch {
	case mfafactor.Admitted(mfa.Method):
		return true, false
	case mfa.Method == "recovery-code":
		return false, true
	default:
		return false, false
	}
}
