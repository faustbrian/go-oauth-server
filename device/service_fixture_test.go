package device

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	auth "github.com/faustbrian/go-authentication/v2"
	authv3 "github.com/faustbrian/go-authentication/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
	oauth "github.com/faustbrian/go-oauth-server"
)

type fixtureClock func() time.Time

func (f fixtureClock) Now() time.Time { return f() }

type fixtureSessionReader func(context.Context, session.SessionLookup) (session.SessionObservation, error)

func (f fixtureSessionReader) ObserveSession(ctx context.Context, q session.SessionLookup) (session.SessionObservation, error) {
	return f(ctx, q)
}

// coreStore satisfies the core OAuth store; device tests never reach it.
type coreStore struct{ oauth.Store }

// fixtureStore is a programmable native device store double. It records the
// executions it receives; it is not persistence.
type fixtureStore struct {
	policy     Config
	executions []oauth.DeviceExecution
	execute    func(context.Context, oauth.DeviceExecution) (oauth.DeviceResult, error)
	inspect    func(context.Context, oauth.DeviceInspection) (oauth.DevicePrompt, error)
	recover    func(context.Context, oauth.DeviceRecovery) (oauth.Completion, error)
}

func (s *fixtureStore) DevicePolicy() Config { return s.policy }
func (s *fixtureStore) ExecuteDevice(ctx context.Context, e oauth.DeviceExecution) (oauth.DeviceResult, error) {
	s.executions = append(s.executions, e)
	return s.execute(ctx, e)
}
func (s *fixtureStore) InspectDevice(ctx context.Context, i oauth.DeviceInspection) (oauth.DevicePrompt, error) {
	return s.inspect(ctx, i)
}
func (s *fixtureStore) RecoverDevice(ctx context.Context, r oauth.DeviceRecovery) (oauth.Completion, error) {
	return s.recover(ctx, r)
}

type fixtureSessionStore struct{ *fixtureStore }

func (s fixtureSessionStore) ExecuteDeviceForSession(ctx context.Context, e oauth.DeviceExecution, _ oauth.DeviceSessionProjection) (oauth.DeviceResult, error) {
	return s.ExecuteDevice(ctx, e)
}

type fixtureConsentStore struct{ *fixtureStore }

func (s fixtureConsentStore) ExecuteDeviceForConsent(ctx context.Context, e oauth.DeviceExecution, _ oauth.DeviceSessionProjection) (oauth.DeviceResult, error) {
	return s.ExecuteDevice(ctx, e)
}

type deviceFixture struct {
	core    *oauth.Service
	config  Config
	store   *fixtureStore
	now     time.Time
	browser auth.BearerCredential
	session *session.SessionObservation
	// clockPanics makes the shared core and device clock panic, as a hostile
	// caller-supplied clock would, after the store has returned.
	clockPanics *atomic.Bool
}

const fixtureIssuer = "https://issuer.example"

// newDeviceFixture composes a real core OAuth service with a public device
// client and a recent verified password session, and a valid device policy.
func newDeviceFixture(t *testing.T) deviceFixture {
	t.Helper()
	now := time.Date(2026, 10, 18, 2, 0, 0, 0, time.UTC)
	key, _ := session.NewDigestKey(1, make([]byte, 32))
	token, _ := session.NewToken(32)
	wire, _ := token.Reveal()
	digest, _ := token.Digest(key, "tenant")
	remember, err := session.ResolveRememberPolicy(session.BrowserSession, session.LifetimeConfig{Default: session.BrowserSession, AbsoluteTTL: time.Hour, IdleTTL: 30 * time.Minute, RefreshAfter: 5 * time.Minute, FreshFor: 15 * time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	binding := func(scope string) session.AuthorityBinding {
		return session.AuthorityBinding{ScopeKey: scope, Version: 1}
	}
	snapshot, err := session.NewAuthoritySnapshot(session.AuthoritySnapshotSpec{Global: binding("global"), Tenant: binding("tenant"), User: binding("user"), Identifier: binding("identifier"), Credential: binding("credential"), SessionFamily: binding("family"), Session: binding("session"), Authorization: binding("authorization")})
	if err != nil {
		t.Fatal(err)
	}
	record, err := session.NewSession(session.SessionSpec{SessionID: "session", FamilyID: "family", TenantID: "tenant", UserID: "user", Audience: "identity-service", Version: 1, FamilyVersion: 1, Remember: remember, Authority: snapshot, Lookup: digest, IssuedAt: now, LastActivityAt: now, Authentication: session.AuthenticationMetadata{Kind: session.AuthenticationVerified, Proof: authv3.Proof{ID: "abcdefghijklmnopqrstuv", Tenant: "tenant", Subject: "user", Method: "password", Assurance: authv3.AssuranceSingleFactor, Purpose: "session-issue", Audience: "identity-service", IssuedAt: now.Add(-time.Minute), ExpiresAt: now.Add(time.Minute)}, ProofVersion: 1, CredentialID: "password", CredentialVersion: 1}})
	if err != nil {
		t.Fatal(err)
	}
	observation := &session.SessionObservation{Session: record, Current: snapshot, Active: true, ReadStartedAt: now, ValidUntil: now.Add(20 * time.Second)}
	reader := fixtureSessionReader(func(context.Context, session.SessionLookup) (session.SessionObservation, error) {
		return *observation, nil
	})
	clockPanics := &atomic.Bool{}
	clock := fixtureClock(func() time.Time {
		if clockPanics.Load() {
			panic("clock diagnostic")
		}
		return now
	})
	sessions, err := session.NewSessionService(reader, session.ServiceConfig{Profile: session.StorageStatefulOpaque, Audience: "identity-service", Clock: clock, MaximumDuration: time.Second, ClockUncertainty: time.Millisecond, LookupKeys: []session.DigestKey{key}})
	if err != nil {
		t.Fatal(err)
	}
	issuer, _ := oauth.NewIssuer(fixtureIssuer)
	owner, _ := oauth.NewPlatformOwner("platform")
	scopes, _ := oauth.NewScopeCatalog([]string{"identity:read", "identity:write"})
	core, err := oauth.NewService(oauth.Config{AccessFormat: oauth.AccessFormatOpaque, Issuer: issuer, Environment: "test", Resource: "https://resource.example", Scopes: scopes, Clients: []oauth.Client{{ID: "screen", Owner: owner, Version: 1, Public: true, AuthenticationMethod: "none", Redirects: []string{"https://client.example/cb"}, Scopes: []string{"identity:read"}, Resource: "https://resource.example", DeviceAuthorization: true}}, Clock: clock, MaximumDuration: time.Second, CodeTTL: time.Minute, ContinuationTTL: time.Minute, AccessTTL: 5 * time.Minute, RefreshTTL: 24 * time.Hour}, oauth.Dependencies{Sessions: sessions, Store: coreStore{}})
	if err != nil {
		t.Fatal(err)
	}
	config := Config{Enabled: true, TenantID: "tenant", VerificationURI: fixtureIssuer + "/device", TokenEndpoint: fixtureIssuer + "/token", AuthorizationEndpoint: fixtureIssuer + "/device_authorization", TTL: 10 * time.Minute, PollInterval: 5 * time.Second, VerificationURICompleteBytes: 512, LookupLimit: 10}
	store := &fixtureStore{policy: config}
	return deviceFixture{core: core, config: config, store: store, now: now, browser: auth.NewBearerCredential(wire), session: observation, clockPanics: clockPanics}
}

func (f deviceFixture) service(t *testing.T, store Store) *Service {
	t.Helper()
	s, err := NewService(f.core, f.config, store)
	if err != nil {
		t.Fatal("valid enabled device composition refused", err)
	}
	return s
}

// issued answers an issuance with the generated custody, committed.
func (f deviceFixture) issued(_ context.Context, e oauth.DeviceExecution) (oauth.DeviceResult, error) {
	return oauth.DeviceResult{Completion: oauth.Completion{Outcome: identity.CommitOutcomeCommitted}, DeviceCode: e.GeneratedDeviceCode, UserCode: e.GeneratedUserCode, ExpiresAt: f.now.Add(f.config.TTL), Interval: f.config.PollInterval}, nil
}
