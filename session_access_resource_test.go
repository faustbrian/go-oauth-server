package oauthserver_test

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	oauth "github.com/faustbrian/go-oauth-server"
)

type sessionAccessReader func(context.Context, string) (oauth.ResourceAccessProjection, error)

func (r sessionAccessReader) ReadSessionAccessResource(ctx context.Context, wire string) (oauth.ResourceAccessProjection, error) {
	return r(ctx, wire)
}

func TestSessionAccessResourcePreservesWireAndEvidenceBounds(t *testing.T) {
	ctx := context.Background()
	start := time.Now().UTC()
	now := start
	issuer, _ := oauth.NewIssuer("https://issuer.example")
	scopes, _ := oauth.NewScopeCatalog([]string{"identity:read"})
	policy := oauth.ResourceVerificationConfig{Issuer: issuer, Environment: "test", TenantID: "tenant", ClientID: "client",
		ClientVersion: 1, Resource: "https://resource.example", Scopes: scopes, Clock: clockFunc(func() time.Time { return now }),
		MaximumDuration: time.Second, Cache: oauth.ResourceCachePolicy{Capacity: 1, ClockUncertainty: time.Second, DecisionRaceBudget: time.Second}}
	projection := oauth.ResourceAccessProjection{Issuer: issuer, Environment: "test", TenantID: "tenant", UserID: "user",
		ClientID: "client", ClientVersion: 1, Resource: policy.Resource, Kind: oauth.TokenAccess, Scopes: scopes.Scopes(),
		ReadStartedAt: start, ValidUntil: start.Add(4 * time.Second), TokenExpiresAt: start.Add(time.Minute)}
	reads := 0
	reader := func(context.Context, string) (oauth.ResourceAccessProjection, error) {
		reads++
		if reads > 1 {
			return oauth.ResourceAccessProjection{}, oauth.ErrUnavailable
		}
		return projection, nil
	}
	wire := strings.Repeat("x", 16384-4) + ".y.z"
	request := oauth.ResourceVerifyRequest{AccessToken: wire, Scope: "identity:read"}
	standard, err := oauth.NewResourceVerifier(policy, resourceReader(reader))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := standard.Verify(ctx, request); !errors.Is(err, oauth.ErrInvalidResourceToken) || reads != 0 {
		t.Fatal("ordinary opaque resource selection accepted a private-size token", err)
	}
	private, err := oauth.NewSessionAccessResourceVerifier(policy, sessionAccessReader(reader))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := private.Verify(ctx, oauth.ResourceVerifyRequest{AccessToken: wire + "a", Scope: request.Scope}); !errors.Is(err, oauth.ErrInvalidResourceToken) || reads != 0 {
		t.Fatal("private wire bound was not enforced before the trusted reader", err)
	}
	first, err := private.Verify(ctx, request)
	if err != nil || reads != 1 || first.ValidUntil() != projection.ValidUntil || first.RequireScope(request.Scope) != nil {
		t.Fatal("private verifier lost the original validated resource evidence", err)
	}
	now = start.Add(time.Second)
	warm, err := private.Verify(ctx, request)
	if err != nil || reads != 1 || warm.ValidUntil() != projection.ValidUntil {
		t.Fatal("warm result reread or changed its original deadline", err)
	}
	now = projection.ValidUntil
	if p, err := private.Verify(ctx, request); !errors.Is(err, oauth.ErrUnavailable) || p.Subject() != "" || reads != 2 || warm.RequireScope(request.Scope) == nil {
		t.Fatal("expired private evidence survived an unavailable refresh", err)
	}
}
