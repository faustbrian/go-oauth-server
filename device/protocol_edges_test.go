package device_test

import (
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"testing"

	device "github.com/faustbrian/go-oauth-server/device"
)

// Every parser refusal is the fixed invalid_request classification, and
// device errors carry their RFC 8628 code under a fixed prefix.
func TestDeviceProtocolRefusalsAndErrorText(t *testing.T) {
	credential := "Basic " + base64.StdEncoding.EncodeToString([]byte("screen:"+strings.Repeat("A", 43)))
	code := strings.Repeat("A", 43)
	many := make([]string, 17)
	for i := range many {
		many[i] = fmt.Sprintf("s%d", i)
	}
	requests := map[string]string{
		"device code in request": "client_id=screen&device_code=" + code,
		"oversized scope":        "client_id=screen&scope=" + strings.Repeat("a", 4097),
		"too many scopes":        "client_id=screen&scope=" + strings.Join(many, "+"),
		"quoted scope":           "client_id=screen&scope=%22read%22",
		"control in client id":   "client_id=scr%01een",
		"duplicate scope":        "client_id=screen&scope=a+a",
	}
	for name, form := range requests {
		if _, err := device.ParseDeviceRequest(form, nil); !errors.Is(err, device.ErrInvalidRequest) {
			t.Errorf("%s: got %v, want invalid_request", name, err)
		}
	}
	if _, err := device.ParseDeviceRequest("client_id=screen", []string{credential}); !errors.Is(err, device.ErrInvalidRequest) {
		t.Fatal("client_id beside Basic credentials admitted", err)
	}
	exchanges := map[string]string{
		"short device code": "grant_type=" + device.GrantType + "&device_code=AAAA&client_id=screen",
		"scope override":    "grant_type=" + device.GrantType + "&device_code=" + code + "&client_id=screen&scope=a",
	}
	for name, form := range exchanges {
		if _, err := device.ParseTokenExchange(form, nil); !errors.Is(err, device.ErrInvalidRequest) {
			t.Errorf("%s: got %v, want invalid_request", name, err)
		}
	}
	if _, err := device.ParseTokenExchange("grant_type="+device.GrantType+"&device_code="+code, []string{"Basic invalid"}); err == nil {
		t.Fatal("malformed Basic credentials admitted a token exchange")
	}
	for e, want := range map[device.Error]string{
		device.ErrInvalidRequest: "device: invalid_request", device.ErrAuthorizationPending: "device: authorization_pending",
		device.ErrSlowDown: "device: slow_down", device.ErrAccessDenied: "device: access_denied",
		device.ErrExpiredToken: "device: expired_token", device.ErrUnavailable: "device: temporarily_unavailable",
	} {
		if e.Error() != want {
			t.Fatalf("%q.Error() = %q, want %q", string(e), e.Error(), want)
		}
	}
}

// Every request and result type redacts under formatting and refuses
// JSON and text marshalling.
func TestDeviceValuesRedactAndRefuseMarshalling(t *testing.T) {
	const want = "device credential request(redacted)"
	type marshaller interface {
		MarshalJSON() ([]byte, error)
		MarshalText() ([]byte, error)
	}
	values := []any{device.DeviceRequest{ClientID: "secret"}, device.Verification{UserCode: "secret"}, device.Approval{ConfirmedUserCode: "secret"}, device.Denial{Origin: "secret"}, device.TokenExchange{DeviceCode: "secret"}, device.Authorization{UserCode: "secret"}, device.PollResult{}, device.Recovery{UserCode: "secret"}}
	for _, v := range values {
		for _, verb := range []string{"%v", "%+v", "%#v", "%s"} {
			if got := fmt.Sprintf(verb, v); got != want {
				t.Fatalf("%T %s = %q", v, verb, got)
			}
		}
		m := v.(marshaller)
		if out, err := m.MarshalJSON(); out != nil || !errors.Is(err, device.ErrInvalidRequest) {
			t.Fatalf("%T marshalled to JSON", v)
		}
		if out, err := m.MarshalText(); out != nil || !errors.Is(err, device.ErrInvalidRequest) {
			t.Fatalf("%T marshalled to text", v)
		}
	}
	var s *device.Service
	if got := fmt.Sprint(s); got != want {
		t.Fatal("service formatting not redacted", got)
	}
}
