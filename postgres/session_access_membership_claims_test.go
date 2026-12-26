package oauthpostgres

import "testing"

func TestNativeMembershipSessionAccessClaimsPreserveOriginalProvenance(t *testing.T) {
	base, err := encodeSessionAccessClaims(sessionAccessClaimsFixture())
	if err != nil {
		t.Fatal(err)
	}
	// This is an issuer-owned projection, not evidence that the values are
	// current. Issuance must independently bind these exact native owner epochs.
	// It names no user; the member is the durable grant user.
	wire := append(base[:len(base)-1], []byte(`,"membership":{"tenant_id":"tenant-fictional","organization_id":"organization-fictional","organization_version":7,"organization_credential_version":3,"member_version":5,"authorization_version":9}}`)...)
	claims, err := decodeSessionAccessClaims(wire)
	if err != nil {
		t.Fatal("explicit native member-bound claims are not supported", err)
	}
	again, err := encodeSessionAccessClaims(claims)
	if err != nil || string(again) != string(wire) {
		t.Fatal("member-bound claim projection lost exact original provenance", err)
	}
}
