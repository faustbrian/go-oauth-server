package oauthserver_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
	oauth "github.com/faustbrian/go-oauth-server"
)

// The public lookup is a distinct trusted seam. Generic protocol lookup and
// client authentication must remain untouched by authenticated public metadata.
type publicReadRegistry struct {
	oauth.Store
	lookup func(context.Context, string) (oauth.Client, error)
}

func (r publicReadRegistry) CurrentPublicClient(ctx context.Context, id string) (oauth.Client, error) {
	return r.lookup(ctx, id)
}
func (publicReadRegistry) CurrentClient(context.Context, string) (oauth.Client, error) {
	panic("public metadata used the generic credential-bearing lookup")
}
func (publicReadRegistry) AuthenticateCurrentClient(context.Context, oauth.Client, oauth.ClientAuthentication) error {
	panic("public metadata attempted client authentication")
}

func publicReadClient(t *testing.T, config oauth.Config, public bool) oauth.Client {
	t.Helper()
	method := "client_secret_basic"
	if public {
		method = "none"
	}
	return oauth.Client{ID: "managed.abcdefghijklmnopqrstuw", Owner: config.ManagedClients.Owner, Version: 7, Public: public, AuthenticationMethod: method, Resource: config.Resource, Redirects: []string{"https://client.example/cb"}, Scopes: []string{"identity:read"}}
}

func publicReadConfig(t *testing.T, now time.Time) oauth.Config {
	t.Helper()
	config := coreConfig(t, now)
	owner, err := oauth.NewPlatformOwner("platform")
	if err != nil {
		t.Fatal(err)
	}
	config.ManagedClients = &oauth.ManagedClientPolicy{Owner: owner, TenantID: "tenant", PublicClients: true, Redirects: []string{"https://client.example/cb"}, Scopes: config.Scopes}
	return config
}

func publicReadAuthentication(t *testing.T, observed *session.SessionObservation, kind string, now time.Time) {
	t.Helper()
	spec, err := observed.Session.Bindings()
	if err != nil {
		t.Fatal(err)
	}
	spec.Remember, err = session.ResolveRememberPolicy(session.BrowserSession, session.LifetimeConfig{Default: session.BrowserSession, AbsoluteTTL: 24 * time.Hour, IdleTTL: time.Hour, RefreshAfter: time.Minute, FreshFor: 15 * time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	spec.Authentication.Proof.IssuedAt = now.Add(-16 * time.Minute)
	switch kind {
	case "password":
		observed.Session, err = session.NewSession(spec)
	case "non-password":
		spec.Authentication.Proof.Method = "oidc"
		observed.Session, err = session.NewSession(spec)
	case "otp":
		spec.Authentication = session.AuthenticationMetadata{Kind: session.AuthenticationOTP}
		metadata, metadataErr := session.NewOTPAuthentication(session.OTPAuthenticationSpec{CommandID: "abcdefghijklmnopqrstuw", SendCommandID: "bbcdefghijklmnopqrstuw", ChallengeID: "temporary-challenge", AttemptID: "cbcdefghijklmnopqrstuw", IdentifierID: "dbcdefghijklmnopqrstuw", IdentifierKind: identity.IdentifierEmail, IdentifierVersion: 1, VerificationVersion: 1, AuthenticatedAt: now.Add(-16 * time.Minute), ValidUntil: now.Add(time.Minute)})
		if metadataErr != nil {
			t.Fatal(metadataErr)
		}
		observed.Session, err = session.NewSessionWithOTP(spec, metadata)
	case "magic-link":
		spec.Authentication = session.AuthenticationMetadata{Kind: session.AuthenticationMagicLink}
		metadata, metadataErr := session.NewMagicLinkAuthentication(session.MagicLinkAuthenticationSpec{CommandID: "abcdefghijklmnopqrstuw", RequestCommandID: "bbcdefghijklmnopqrstuw", CapabilityID: "temporary-capability", IdentifierID: "dbcdefghijklmnopqrstuw", IdentifierVersion: 1, VerificationVersion: 1, AuthenticatedAt: now.Add(-16 * time.Minute), ValidUntil: now.Add(time.Minute)})
		if metadataErr != nil {
			t.Fatal(metadataErr)
		}
		observed.Session, err = session.NewSessionWithMagicLink(spec, metadata)
	case "anonymous":
		spec.Authentication = session.AuthenticationMetadata{Kind: session.AuthenticationAnonymous, AnonymousAt: now}
		observed.Session, err = session.NewSession(spec)
	default:
		t.Fatal("unknown authentication fixture")
	}
	if err != nil {
		t.Fatal(err)
	}
}

func TestClientGetPublicAllowsCurrentUsersWithoutPrivateManagementPermission(t *testing.T) {
	for _, kind := range []string{"password", "non-password", "otp", "magic-link"} {
		for _, public := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/public=%t", kind, public), func(t *testing.T) {
				sessions, bearer, now, observed := coreSessionFixture(t)
				publicReadAuthentication(t, observed, kind, now)
				if life, err := observed.Session.Lifetime(now); err != nil || life.Fresh {
					t.Fatal("fixture must be current without sensitive-change freshness", err)
				}
				config := publicReadConfig(t, now)
				client := publicReadClient(t, config, public)
				calls := 0
				// No ClientReader or client-management permission is supplied.
				registry := publicReadRegistry{lookup: func(ctx context.Context, id string) (oauth.Client, error) {
					calls++
					if _, ok := ctx.Deadline(); !ok || id != client.ID {
						t.Fatal("unbounded or incorrectly addressed current lookup")
					}
					return client, nil
				}}
				service, err := oauth.NewService(config, oauth.Dependencies{Sessions: sessions, Store: registry, Clients: registry})
				if err != nil {
					t.Fatal(err)
				}
				request := oauth.ClientGetPublicRequest{TenantID: "tenant", Session: bearer, ClientID: client.ID}
				got, err := service.ClientGetPublic(context.Background(), request)
				if err != nil || got != (oauth.ClientGetPublicResult{Client: oauth.PublicClientProjection{ClientID: client.ID, Public: public}}) || calls != 1 {
					t.Fatal("ordinary current user could not read actual registration class", err)
				}
				wire, err := json.Marshal(got)
				var decoded map[string]any
				if err != nil || json.Unmarshal(wire, &decoded) != nil || !reflect.DeepEqual(decoded, map[string]any{"client": map[string]any{"client_id": client.ID, "public": public}}) {
					t.Fatal("public projection disclosed more than the explicit allowlist")
				}
				if strings.Contains(fmt.Sprintf("%+v", request), bearer.Token()) {
					t.Fatal("public read request logged browser custody")
				}
				if _, err := json.Marshal(request); err == nil {
					t.Fatal("public read request implicitly serialized custody")
				}
			})
		}
	}
}

func TestClientGetPublicRejectsNoncurrentAnonymousAndWrongTenant(t *testing.T) {
	for _, mode := range []string{"inactive", "anonymous", "expired-observation", "wrong-request-tenant", "wrong-record-tenant", "static", "malformed-id", "empty-id", "disabled-profile"} {
		t.Run(mode, func(t *testing.T) {
			sessions, bearer, now, observed := coreSessionFixture(t)
			config := publicReadConfig(t, now)
			request := oauth.ClientGetPublicRequest{TenantID: "tenant", Session: bearer, ClientID: "managed.abcdefghijklmnopqrstuw"}
			switch mode {
			case "inactive":
				observed.Active = false
			case "anonymous":
				publicReadAuthentication(t, observed, "anonymous", now)
			case "expired-observation":
				observed.ReadStartedAt, observed.ValidUntil = now.Add(-20*time.Second), now
			case "wrong-request-tenant":
				request.TenantID = "other"
			case "wrong-record-tenant":
				spec, _ := observed.Session.Bindings()
				spec.TenantID, spec.Authentication.Proof.Tenant = "other", "other"
				var err error
				observed.Session, err = session.NewSession(spec)
				if err != nil {
					t.Fatal(err)
				}
			case "static":
				request.ClientID = config.Clients[0].ID
			case "malformed-id":
				request.ClientID = "managed."
			case "empty-id":
				request.ClientID = ""
			case "disabled-profile":
				config.ManagedClients = nil
			}
			registry := publicReadRegistry{lookup: func(context.Context, string) (oauth.Client, error) {
				t.Fatal("inadmissible public read reached current registration")
				return oauth.Client{}, oauth.ErrInvalidClient
			}}
			service, err := oauth.NewService(config, oauth.Dependencies{Sessions: sessions, Store: registry, Clients: registry})
			if err != nil {
				t.Fatal(err)
			}
			got, err := service.ClientGetPublic(context.Background(), request)
			if err == nil || got != (oauth.ClientGetPublicResult{}) {
				t.Fatal("noncurrent or incorrectly scoped read disclosed metadata")
			}
		})
	}
}

func TestClientGetPublicWithholdsSessionSourceFailuresAndCanceledCalls(t *testing.T) {
	for _, mode := range []string{"unavailable-session", "canceled-session", "canceled-before-call", "deadline-before-call"} {
		t.Run(mode, func(t *testing.T) {
			sessions, bearer, now, _ := coreSessionFixture(t)
			config := publicReadConfig(t, now)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			var expected error
			switch mode {
			case "unavailable-session", "canceled-session":
				key, err := session.NewDigestKey(1, make([]byte, 32))
				if err != nil {
					t.Fatal(err)
				}
				reader := sessionReader(func(context.Context, session.SessionLookup) (session.SessionObservation, error) {
					if mode == "canceled-session" {
						cancel()
					}
					return session.SessionObservation{}, session.ErrUnavailable
				})
				sessions, err = session.NewSessionService(reader, session.ServiceConfig{Profile: session.StorageStatefulOpaque, Audience: "identity-service", Clock: clockFunc(func() time.Time { return now }), MaximumDuration: time.Second, ClockUncertainty: time.Millisecond, LookupKeys: []session.DigestKey{key}})
				if err != nil {
					t.Fatal(err)
				}
				expected = oauth.ErrUnavailable
				if mode == "canceled-session" {
					expected = context.Canceled
				}
			case "canceled-before-call":
				cancel()
				expected = context.Canceled
			case "deadline-before-call":
				var deadlineCancel context.CancelFunc
				ctx, deadlineCancel = context.WithDeadline(ctx, time.Now().Add(-time.Second))
				defer deadlineCancel()
				expected = context.DeadlineExceeded
			}
			registry := publicReadRegistry{lookup: func(context.Context, string) (oauth.Client, error) {
				t.Fatal("failed session source reached registration lookup")
				return oauth.Client{}, oauth.ErrInvalidClient
			}}
			service, err := oauth.NewService(config, oauth.Dependencies{Sessions: sessions, Store: registry, Clients: registry})
			if err != nil {
				t.Fatal(err)
			}
			got, err := service.ClientGetPublic(ctx, oauth.ClientGetPublicRequest{TenantID: "tenant", Session: bearer, ClientID: "managed.abcdefghijklmnopqrstuw"})
			if !errors.Is(err, expected) || got != (oauth.ClientGetPublicResult{}) {
				t.Fatal("session source failure lost classification or disclosed metadata", err)
			}
		})
	}
}

func TestClientGetPublicNormalizesAbsentAndDisabledButPreservesOperationalFailures(t *testing.T) {
	for _, mode := range []string{"unknown", "disabled", "withdrawn-public-class", "unavailable", "deadline", "canceled", "expired-after-read", "clock-backward", "wrong-owner", "wrong-resource", "wrong-client", "unselected-class", "panic"} {
		t.Run(mode, func(t *testing.T) {
			sessions, bearer, now, _ := coreSessionFixture(t)
			config := publicReadConfig(t, now)
			clock := now
			config.Clock = clockFunc(func() time.Time { return clock })
			client := publicReadClient(t, config, false)
			if mode == "withdrawn-public-class" {
				client = publicReadClient(t, config, true)
				config.ManagedClients.PublicClients = false
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			registry := publicReadRegistry{lookup: func(context.Context, string) (oauth.Client, error) {
				switch mode {
				case "unknown", "disabled":
					return oauth.Client{}, oauth.ErrInvalidClient
				case "unavailable":
					return client, oauth.ErrUnavailable
				case "deadline":
					return client, context.DeadlineExceeded
				case "canceled":
					cancel()
				case "expired-after-read":
					clock = now.Add(20 * time.Second)
				case "clock-backward":
					clock = now.Add(-time.Nanosecond)
				case "wrong-owner":
					client.Owner, _ = oauth.NewPlatformOwner("other")
				case "wrong-resource":
					client.Resource = "https://other.example"
				case "wrong-client":
					client.ID = "managed.bbcdefghijklmnopqrstuw"
				case "unselected-class":
					client.Scopes = []string{"openid"}
				case "panic":
					panic("temporary fixture failure")
				}
				return client, nil
			}}
			service, err := oauth.NewService(config, oauth.Dependencies{Sessions: sessions, Store: registry, Clients: registry})
			if err != nil {
				t.Fatal(err)
			}
			got, err := service.ClientGetPublic(ctx, oauth.ClientGetPublicRequest{TenantID: "tenant", Session: bearer, ClientID: client.ID})
			if err == nil || got != (oauth.ClientGetPublicResult{}) {
				t.Fatal("failed current lookup disclosed metadata")
			}
			if (mode == "unknown" || mode == "disabled" || mode == "withdrawn-public-class" || mode == "wrong-owner" || mode == "wrong-resource" || mode == "wrong-client" || mode == "unselected-class") && !errors.Is(err, oauth.ErrInvalidClient) {
				t.Fatal("absent and disabled registrations differ", err)
			}
			if mode == "deadline" && !errors.Is(err, context.DeadlineExceeded) || mode == "canceled" && !errors.Is(err, context.Canceled) {
				t.Fatal("context failure lost its classification", err)
			}
			if (mode == "unavailable" || mode == "panic") && !errors.Is(err, oauth.ErrUnavailable) {
				t.Fatal("operational failure became not-found", err)
			}
		})
	}
}

func TestClientGetPublicRequiresDedicatedRegistryWithoutGenericFallback(t *testing.T) {
	sessions, bearer, now, _ := coreSessionFixture(t)
	config := publicReadConfig(t, now)
	client := publicReadClient(t, config, false)
	registry := preflightRegistry{lookup: func(context.Context, string) (oauth.Client, error) {
		t.Fatal("missing public registry fell back to the generic current lookup")
		return client, nil
	}}
	service, err := oauth.NewService(config, oauth.Dependencies{Sessions: sessions, Store: registry, Clients: registry})
	if err != nil {
		t.Fatal(err)
	}
	got, err := service.ClientGetPublic(context.Background(), oauth.ClientGetPublicRequest{TenantID: "tenant", Session: bearer, ClientID: client.ID})
	if !errors.Is(err, oauth.ErrUnavailable) || got != (oauth.ClientGetPublicResult{}) {
		t.Fatal("missing dedicated registry did not fail closed", err)
	}
}
