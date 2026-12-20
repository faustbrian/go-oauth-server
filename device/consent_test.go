package device_test

import (
	"errors"
	"testing"

	auth "github.com/faustbrian/go-authentication/v2"
	device "github.com/faustbrian/go-oauth-server/device"
)

func TestConsentBoundIssuanceDeniesDisabledService(t *testing.T) {
	service, err := device.NewService(nil, device.Config{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := service.AuthorizeForConsent(t.Context(), device.DeviceRequest{}, auth.BearerCredential{}); !errors.Is(err, device.ErrAccessDenied) {
		t.Fatal("disabled consent-bound issuance did not deny", err)
	}
}
