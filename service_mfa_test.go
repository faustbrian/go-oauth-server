package oauthserver_test

import (
	"context"
	"errors"
	"testing"
	"time"

	authv3 "github.com/faustbrian/go-authentication/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
	oauthserver "github.com/faustbrian/go-oauth-server"
)

// authorizeProfiles rebuilds the fixture's genuine session record, under the
// same lookup digest, as each session profile the issuer must judge.
func authorizeProfiles(t *testing.T, observed *session.SessionObservation, now time.Time) map[string]session.Session {
	t.Helper()
	base, err := observed.Session.Bindings()
	if err != nil {
		t.Fatal(err)
	}
	build := func(method string, edit func(*session.SessionSpec, *session.AuthoritySnapshotSpec)) session.Session {
		t.Helper()
		spec := base
		vector, err := spec.Authority.Bindings()
		if err != nil {
			t.Fatal(err)
		}
		if method != "" {
			vector.Factor = session.OptionalAuthorityBinding{Present: true, Binding: session.AuthorityBinding{ScopeKey: "factor", Version: 7}}
			spec.Authentication.Proof.Purpose = session.PasswordMFAPrimaryPurpose
		}
		if edit != nil {
			edit(&spec, &vector)
		}
		spec.Authority, err = session.NewAuthoritySnapshot(vector)
		if err != nil {
			t.Fatal(err)
		}
		if method == "" {
			record, err := session.NewSession(spec)
			if err != nil {
				t.Fatal(err)
			}
			return record
		}
		remember, err := spec.Remember.Bindings()
		if err != nil {
			t.Fatal(err)
		}
		factor := session.MFAAuthenticationSpec{CommandID: "BAQEBAQEBAQEBAQEBAQEBA", PrimaryCommandID: "AwMDAwMDAwMDAwMDAwMDAw", ContinuationID: "BQUFBQUFBQUFBQUFBQUFBQ", ContinuationScopeDigest: [32]byte{1}, Method: method, FactorID: "BgYGBgYGBgYGBgYGBgYGBg", EnrollmentVersion: 1, FactorAuthorityVersion: 7, ContinuationVersion: 1, Remember: remember, VerifiedAt: now, ValidUntil: now.Add(time.Minute)}
		if method == "recovery-code" {
			factor.RecoverySetID, factor.RecoverySetVersion = "BwcHBwcHBwcHBwcHBwcHBw", 2
		}
		mfa, err := session.NewMFAAuthentication(factor)
		if err != nil {
			t.Fatal(err)
		}
		record, err := session.NewSessionWithPasswordMFA(spec, mfa)
		if err != nil {
			t.Fatal(method, err)
		}
		return record
	}
	primaryID := func(s *session.SessionSpec, _ *session.AuthoritySnapshotSpec) {
		s.Authentication.Proof.ID = "AwMDAwMDAwMDAwMDAwMDAw"
	}
	return map[string]session.Session{
		"password":          observed.Session,
		"password/TOTP":     build("totp", primaryID),
		"password/recovery": build("recovery-code", primaryID),
		"organization": build("", func(_ *session.SessionSpec, v *session.AuthoritySnapshotSpec) {
			v.ActiveOrganizationID = "organization"
			v.Organization = session.OptionalAuthorityBinding{Present: true, Binding: session.AuthorityBinding{ScopeKey: "organization", Version: 1}}
		}),
		"passkey": build("", func(s *session.SessionSpec, v *session.AuthoritySnapshotSpec) {
			s.Authentication.Proof.Method, s.Authentication.Proof.Assurance = "passkey", authv3.AssurancePhishingResistant
			v.Factor = session.OptionalAuthorityBinding{Present: true, Binding: session.AuthorityBinding{ScopeKey: "factor", Version: 1}}
			v.Passkey = session.OptionalAuthorityBinding{Present: true, Binding: session.AuthorityBinding{ScopeKey: "passkey", Version: 1}}
		}),
	}
}

// Authorize admits a single-factor password session and a password/TOTP
// session behind the real session service, sends a recovery-code session back
// to sign in, and refuses organization and passkey sessions, all before any
// OAuth state is touched.
func TestAuthorizeAdmitsOnlyPasswordAndPasswordMFASessions(t *testing.T) {
	sessions, bearer, now, observed := coreSessionFixture(t)
	profiles := authorizeProfiles(t, observed, now)
	for name, record := range profiles {
		t.Run(name, func(t *testing.T) {
			calls := 0
			store := authorizationStore{call: func(_ context.Context, c oauthserver.AuthorizationCommand) (oauthserver.AuthorizeResult, error) {
				calls++
				continuation, err := oauthserver.NewToken()
				return oauthserver.AuthorizeResult{Outcome: oauthserver.ConsentRequired, Continuation: continuation, ExpiresAt: now.Add(time.Minute)}, err
			}}
			service, err := oauthserver.NewService(coreConfig(t, now), oauthserver.Dependencies{Sessions: sessions, Store: store})
			if err != nil {
				t.Fatal(err)
			}
			spec, _ := record.Bindings()
			observed.Session, observed.Current, observed.Active = record, spec.Authority, true
			result, err := service.Authorize(context.Background(), oauthserver.AuthorizeRequest{TenantID: "tenant", Session: bearer, Request: coreAuthorization(), Network: "127.0.0.1"})
			admitted := name == "password" || name == "password/TOTP"
			if admitted {
				if err != nil || result.Outcome != oauthserver.ConsentRequired || calls != 1 {
					t.Fatal("admitted session profile did not reach consent", err)
				}
				return
			}
			if name == "password/recovery" {
				// A genuine recovery-code session is below the factor policy:
				// the browser must sign in again, with no OAuth state touched.
				if err != nil || result.Outcome != oauthserver.LoginRequired || calls != 0 || result.Continuation != (oauthserver.Token{}) {
					t.Fatal("recovery-code session was not sent back to sign in", err, result.Outcome, calls)
				}
				return
			}
			if !errors.Is(err, oauthserver.ErrAccessDenied) || calls != 0 || result.Continuation != (oauthserver.Token{}) {
				t.Fatal("refused session profile reached OAuth persistence", err, calls)
			}
		})
	}
}

// Managed client registration admits a single-factor password session and a
// password/TOTP session, and refuses recovery-code, organization and passkey
// sessions before the store is reached.
func TestClientCreateAdmitsOnlyPasswordAndPasswordMFASessions(t *testing.T) {
	sessions, bearer, now, observed := coreSessionFixture(t)
	profiles := authorizeProfiles(t, observed, now)
	c := coreConfig(t, now)
	owner, _ := oauthserver.NewPlatformOwner("platform")
	scopes, _ := oauthserver.NewScopeCatalog([]string{"identity:read"})
	c.ManagedClients = &oauthserver.ManagedClientPolicy{Owner: owner, TenantID: "tenant", Redirects: []string{"https://client.example/cb"}, Scopes: scopes}
	csrf, _ := session.NewCSRFToken()
	key, _ := identity.NewIdempotencyKey([]byte("client-create-mfa"))
	r := oauthserver.ClientManagementRequest{Owner: owner, TenantID: "tenant", Session: bearer, CSRF: csrf, Origin: c.Issuer.String(), Network: "192.0.2.1", RequestKey: key, Redirects: []string{"https://client.example/cb"}, Scopes: []string{"identity:read"}}
	for name, record := range profiles {
		t.Run(name, func(t *testing.T) {
			calls := 0
			store := managedStore{call: func(_ context.Context, e oauthserver.ClientManagementExecution) (oauthserver.ClientManagementResult, error) {
				calls++
				if e.ValidateAt(now) != nil {
					t.Fatal("admitted session lost management custody")
				}
				return oauthserver.ClientManagementResult{Completion: oauthserver.Completion{Outcome: identity.CommitOutcomeCommitted}}, nil
			}}
			service, err := oauthserver.NewService(c, oauthserver.Dependencies{Sessions: sessions, Store: store, Clients: store})
			if err != nil {
				t.Fatal(err)
			}
			spec, _ := record.Bindings()
			observed.Session, observed.Current, observed.Active = record, spec.Authority, true
			_, err = service.ClientCreate(context.Background(), r)
			if name == "password" || name == "password/TOTP" {
				if err != nil || calls != 1 {
					t.Fatal("admitted session could not register a client", err)
				}
				return
			}
			if err == nil || calls != 0 {
				t.Fatal("refused session profile reached client management", err, calls)
			}
		})
	}
}
