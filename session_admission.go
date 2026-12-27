package oauthserver

import (
	authv3 "github.com/faustbrian/go-authentication/v3"
	"github.com/faustbrian/go-identity/session"
)

// browserSessionAdmitted reports whether a verified tenant session may act at
// the issuer's browser endpoints: a single-factor password session, or a
// completed password/MFA session whose second factor is TOTP, OTP or a
// security key. Both keep the password as their primary proof. Organization,
// passkey, recovery-code and every other session profile deny. The trusted
// store must still fence the original directory, credential, policy, session
// and, for an MFA session, its original factor in protected Work.
func browserSessionAdmitted(record session.Session, spec session.SessionSpec) bool {
	if spec.Authentication.Kind != session.AuthenticationVerified || spec.Authentication.Proof.Method != "password" || spec.Authentication.Proof.Assurance != authv3.AssuranceSingleFactor {
		return false
	}
	authority, err := spec.Authority.Bindings()
	if err != nil || authority.Organization.Present || authority.Passkey.Present {
		return false
	}
	factor := record.MFAAuthentication()
	if factor == (session.MFAAuthentication{}) {
		return !authority.Factor.Present
	}
	mfa, err := factor.Bindings()
	if err != nil || !authority.Factor.Present || spec.Authentication.Proof.Purpose != session.PasswordMFAPrimaryPurpose || string(mfa.PrimaryCommandID) != string(spec.Authentication.Proof.ID) {
		return false
	}
	return mfa.Method == "totp" || mfa.Method == "otp" || mfa.Method == "security-key"
}
