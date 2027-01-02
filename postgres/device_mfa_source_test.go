package oauthpostgres

import (
	"errors"
	"testing"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	oauth "github.com/faustbrian/go-oauth-server"
)

var (
	errSingleDerivation = errors.New("single-factor derivation")
	errMultiDerivation  = errors.New("password/MFA derivation")
)

func singleDerivation(sessionpg.IdentifierAdmissionConfig, session.Session, identity.CommandBinding) (kernel.DirectoryAuthorityAdmission, kernel.CredentialAdmission, kernel.UserAuthorizationAdmission, error) {
	return kernel.DirectoryAuthorityAdmission{}, kernel.CredentialAdmission{}, kernel.UserAuthorizationAdmission{}, errSingleDerivation
}

func multiDerivation(sessionpg.IdentifierAdmissionConfig, session.Session, identity.CommandBinding) (kernel.DirectoryAuthorityAdmission, kernel.CredentialAdmission, kernel.UserAuthorizationAdmission, error) {
	return kernel.DirectoryAuthorityAdmission{}, kernel.CredentialAdmission{}, kernel.UserAuthorizationAdmission{}, errMultiDerivation
}

// A device source keeps the single-factor derivation without a second factor,
// takes the MFA derivation for a factor the issuer admits, and refuses a
// recovery-code source before any Work, as authorize does.
func TestDeviceSourceDerivationAdmitsOnlyIssuerFactors(t *testing.T) {
	derivedBy := func(derive sessionDerivation) error {
		_, _, _, err := derive(sessionpg.IdentifierAdmissionConfig{}, session.Session{}, identity.CommandBinding{})
		return err
	}
	single, _ := amrSession(t, "", nil)
	if derive, mfa, err := deviceSourceDerivation(single, singleDerivation, multiDerivation); err != nil || mfa || !errors.Is(derivedBy(derive), errSingleDerivation) {
		t.Fatal("single-factor device source changed derivation", mfa, err)
	}
	for _, method := range []string{"totp", "otp", "security-key"} {
		record, _ := amrSession(t, method, nil)
		if derive, mfa, err := deviceSourceDerivation(record, singleDerivation, multiDerivation); err != nil || !mfa || !errors.Is(derivedBy(derive), errMultiDerivation) {
			t.Fatal("admitted MFA device source did not take the fenced MFA derivation", method, mfa, err)
		}
	}
	recovery, _ := amrSession(t, "recovery-code", nil)
	if derive, mfa, err := deviceSourceDerivation(recovery, singleDerivation, multiDerivation); !errors.As(err, new(identity.ForbiddenError)) || mfa || derive != nil {
		t.Fatal("recovery-code device source reached a derivation", err)
	}
}

// A device command's source session is always the device record's own frozen
// grant source, never one supplied beside it: after approval the issuance
// subject cannot replace it.
func TestDevicePhaseTakesTheRecordsOwnSource(t *testing.T) {
	approvedSession, _ := amrSession(t, "totp", nil)
	otherSession, _ := amrSession(t, "", func(s *session.SessionSpec, _ *session.AuthoritySnapshotSpec) { s.SessionID = "other-device-session" })
	recordSource, err := sessionpg.OriginalSessionFields(approvedSession)
	if err != nil {
		t.Fatal(err)
	}
	otherSource, err := sessionpg.OriginalSessionFields(otherSession)
	if err != nil || sameJSON(recordSource, otherSource) {
		t.Fatal("fixture sources are not distinct", err)
	}
	approved := deviceRecord{ID: "device-a", Tenant: "tenant", State: "approved", Details: deviceDetails{Grant: &grantRecord{ID: "device-a", Tenant: "tenant", User: "user", Source: recordSource}}}
	for _, action := range []oauth.DeviceAction{oauth.DevicePoll, oauth.DeviceCancel} {
		g := deviceGrant(oauth.Client{ID: "screen"}, deviceMutation{Action: action, Before: approved, After: approved, Issuance: &DeviceIssuanceSubject{User: "user-b", Source: otherSource}}, approved)
		if g.User != "user" || !sameJSON(g.Source, recordSource) {
			t.Fatal("device command took a source other than its record's own", action)
		}
		if len(g.Source) > 0 && &g.Source[0] == &approved.Details.Grant.Source[0] {
			t.Fatal("device phase shares the record's source slice")
		}
	}
}
