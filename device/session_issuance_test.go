package device

import (
	"context"
	"errors"
	"testing"

	auth "github.com/faustbrian/go-authentication/v2"
)

func TestSessionIssuanceIsExplicitAndDisabledWithoutOwners(t *testing.T) {
	s, err := NewService(nil, Config{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	selected, ok := any(s).(interface {
		AuthorizeForSession(context.Context, DeviceRequest, auth.BearerCredential) (Authorization, error)
	})
	if !ok {
		t.Fatal("explicit subject-bound issuance is unavailable")
	}
	if _, err := selected.AuthorizeForSession(context.Background(), DeviceRequest{}, auth.BearerCredential{}); !errors.Is(err, ErrAccessDenied) {
		t.Fatal("disabled subject-bound issuance did not deny", err)
	}
}
