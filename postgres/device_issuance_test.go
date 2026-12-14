package oauthpostgres

import (
	"encoding/json"
	"testing"

	identity "github.com/faustbrian/go-identity"
	oauth "github.com/faustbrian/go-oauth-server"
)

// These public projections retain the existing unkeyed consumer layout.
var _ = DeviceMutation{0, DeviceRecord{}, DeviceRecord{}, ""}
var _ = DeviceDetails{oauth.DevicePolicy{}, "", "", "", 0, [32]byte{}, "", 0, 0, nil, nil}

func TestNativeDeviceIssuanceEnvelopePreservesDistinctSubjectAndLegacyDecoding(t *testing.T) {
	details := DeviceDetails{Issuer: "https://issuer.example", Scopes: []string{"identity:read"}}
	ordinary, err := EncodeDeviceIssuanceDetails(details, nil)
	if err != nil {
		t.Fatal(err)
	}
	legacy, err := json.Marshal(details)
	if err != nil || string(ordinary) != string(legacy) {
		t.Fatal("ordinary row encoding changed", err)
	}
	decoded, subject, err := DecodeDeviceIssuanceDetails(legacy)
	if err != nil || subject != nil || !sameJSON(decoded, details) {
		t.Fatal("new reader changed the existing unbound row", err)
	}
	bound := &DeviceIssuanceSubject{User: "original-user", Source: []identity.FeatureField{{Name: "original-field", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: "original-value"}}}}
	wire, err := EncodeDeviceIssuanceDetails(details, bound)
	if err != nil {
		t.Fatal(err)
	}
	decoded, subject, err = DecodeDeviceIssuanceDetails(wire)
	if err != nil || !SameDeviceIssuanceSubject(subject, bound) || decoded.Grant != nil || !sameJSON(decoded, details) {
		t.Fatal("issuance provenance changed or became an approved grant", err)
	}
	if _, err := DecodeDeviceDetails(wire); err == nil {
		t.Fatal("legacy reader silently discarded subject restriction")
	}
	subject.Source[0].Value.Text = "different-value"
	if SameDeviceIssuanceSubject(subject, bound) {
		t.Fatal("full original subject evidence was not compared")
	}
}
