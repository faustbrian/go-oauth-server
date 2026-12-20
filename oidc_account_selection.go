package oauthserver

import (
	"fmt"

	auth "github.com/faustbrian/go-authentication/v2"
	"github.com/faustbrian/go-identity/session"
)

// AccountSelectionBrowser borrows the actual authenticated account container.
// Its scope is routing metadata, not permission to select another account.
type AccountSelectionBrowser struct {
	Scope      session.SessionSetScope
	Credential session.SessionSetCredential
}

// AccountSelectionRequest borrows an independent ordinary target cookie and
// synchronizer. TargetSessionID is only a locator; native membership, committed
// SelectActive and the original OAuth continuation must all be checked.
// No user ID, public receipt or caller-owned idempotency key is accepted.
type AccountSelectionRequest struct {
	Browser          AccountSelectionBrowser
	TargetSessionID  string
	TargetSession    auth.BearerCredential
	TargetCSRF       session.CSRFToken
	Reauthentication *AccountSelectionReauthentication
}

// AccountSelectionReauthentication borrows a new genuine cookie and its own
// synchronizer for the selected member. It cannot replace the original actor
// or the enrolled target's independent account-container custody.
type AccountSelectionReauthentication struct {
	Session auth.BearerCredential
	CSRF    session.CSRFToken
}

func (AccountSelectionReauthentication) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("oauthserver.AccountSelectionReauthentication(redacted)"))
}
func (AccountSelectionReauthentication) MarshalJSON() ([]byte, error) { return nil, ErrInvalidRequest }
func (AccountSelectionReauthentication) MarshalText() ([]byte, error) { return nil, ErrInvalidRequest }

func (AccountSelectionBrowser) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("oauthserver.AccountSelectionBrowser(redacted)"))
}
func (AccountSelectionBrowser) MarshalJSON() ([]byte, error) { return nil, ErrInvalidRequest }
func (AccountSelectionBrowser) MarshalText() ([]byte, error) { return nil, ErrInvalidRequest }
func (AccountSelectionRequest) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("oauthserver.AccountSelectionRequest(redacted)"))
}
func (AccountSelectionRequest) MarshalJSON() ([]byte, error) { return nil, ErrInvalidRequest }
func (AccountSelectionRequest) MarshalText() ([]byte, error) { return nil, ErrInvalidRequest }
