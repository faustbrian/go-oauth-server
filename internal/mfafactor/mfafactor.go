// Package mfafactor holds the one set of second factors the issuer admits on
// a password/MFA session. Authorize (browserSessionAdmission) and grant
// issuance (the postgres store's ID-token AMR and its MFA source check) both
// read it, so a security allowlist exists once.
package mfafactor

// Admitted reports whether a completed password/MFA session's second factor
// is one the issuer admits: TOTP, OTP or a security key. A recovery code, or
// any other method, is not admitted.
func Admitted(method string) bool {
	switch method {
	case "totp", "otp", "security-key":
		return true
	default:
		return false
	}
}
