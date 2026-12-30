package mfafactor

import "testing"

// The admitted set is a security allowlist: widening or narrowing it changes
// which sessions may authorize and receive grants, so it is pinned exactly.
func TestAdmittedPinsTheIssuerSecondFactorSet(t *testing.T) {
	for _, method := range []string{"totp", "otp", "security-key"} {
		if !Admitted(method) {
			t.Fatal("admitted second factor refused", method)
		}
	}
	for _, method := range []string{"", "recovery-code", "password", "passkey", "TOTP", "security_key", "webauthn", "sms"} {
		if Admitted(method) {
			t.Fatal("unadmitted second factor accepted", method)
		}
	}
}
