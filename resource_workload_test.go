package oauthserver_test

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	oauth "github.com/faustbrian/go-oauth-server"
)

type workloadResourceReader func(context.Context, string) (oauth.WorkloadResourceAccessProjection, error)

func (f workloadResourceReader) ReadWorkloadResourceAccess(ctx context.Context, token string) (oauth.WorkloadResourceAccessProjection, error) {
	return f(ctx, token)
}

func workloadResourcePolicy(now *time.Time) (oauth.WorkloadResourceVerificationConfig, oauth.WorkloadResourceAccessProjection) {
	issuer, _ := oauth.NewIssuer("https://issuer.example")
	owner, _ := oauth.NewPlatformOwner("deployment")
	scopes, _ := oauth.NewScopeCatalog([]string{"workload:read", "workload:write"})
	c := oauth.WorkloadResourceVerificationConfig{Issuer: issuer, Environment: "test", TenantID: "tenant", Owner: owner, WorkloadID: "worker", ClientID: "machine", ClientVersion: 1, Resource: "https://resource.example", Scopes: scopes, GlobalAuthorityID: "deployment", PolicyNamespace: "workloads", ClientPolicyNamespace: "exchange-clients", Clock: clockFunc(func() time.Time { return *now }), MaximumDuration: time.Second}
	p := oauth.WorkloadResourceAccessProjection{Issuer: issuer, Environment: c.Environment, TenantID: c.TenantID, Owner: owner, WorkloadID: c.WorkloadID, ClientID: c.ClientID, ClientVersion: c.ClientVersion, Resource: c.Resource, Scopes: []string{"workload:read"}, Kind: oauth.TokenAccess, GlobalAuthorityID: c.GlobalAuthorityID, PolicyNamespace: c.PolicyNamespace, ClientPolicyNamespace: c.ClientPolicyNamespace, GlobalVersion: 1, TenantVersion: 1, WorkloadAuthorizationVersion: 1, ClientAuthorizationVersion: 1, Lineage: oauth.WorkloadResourceLineage{GrantID: "grant", GrantVersion: 1, RootID: "root", RootVersion: 1, ParentID: "root", ParentVersion: 1, TokenID: "child", Depth: 1}, ReadStartedAt: *now, ValidUntil: now.Add(20 * time.Second), TokenExpiresAt: now.Add(8 * time.Second)}
	return c, p
}

func TestWorkloadResourceVerifierPreservesMachineCallerAndLineage(t *testing.T) {
	now := time.Now().UTC()
	c, projection := workloadResourcePolicy(&now)
	v, err := oauth.NewWorkloadResourceVerifier(c, workloadResourceReader(func(context.Context, string) (oauth.WorkloadResourceAccessProjection, error) { return projection, nil }))
	if err != nil {
		t.Fatal(err)
	}
	p, err := v.Verify(context.Background(), oauth.ResourceVerifyRequest{AccessToken: "borrowed-access", Scope: "workload:read"})
	if err != nil || p.Owner() != c.Owner || p.WorkloadID() != "worker" || p.ClientID() != "machine" || p.ClientVersion() != 1 || p.TenantID() != "tenant" || p.Resource() != c.Resource || p.Lineage() != projection.Lineage || p.ReadStartedAt() != projection.ReadStartedAt || p.ValidUntil() != projection.TokenExpiresAt || p.RequireScope("workload:read") != nil {
		t.Fatal("machine identity, exact caller, lineage or original expiry lost", err)
	}
	if p.RequireScope("workload:write") == nil {
		t.Fatal("narrow principal expanded beyond required scope")
	}
	copy := p
	now = projection.TokenExpiresAt
	if !errors.Is(copy.RequireScope("workload:read"), oauth.ErrInvalidResourceToken) {
		t.Fatal("copied machine principal renewed its original expiry")
	}
	if (oauth.WorkloadResourcePrincipal{}).RequireScope("workload:read") == nil {
		t.Fatal("zero machine principal admitted")
	}
	if text := fmt.Sprintf("%+v", p); strings.Contains(text, "worker") || strings.Contains(text, "root") {
		t.Fatal("implicit formatting disclosed correlated machine identity")
	}
}

func TestWorkloadResourceVerifierStrictFreshReadsFailClosed(t *testing.T) {
	now := time.Now().UTC()
	c, original := workloadResourcePolicy(&now)
	projection, failure := original, error(nil)
	v, err := oauth.NewWorkloadResourceVerifier(c, workloadResourceReader(func(context.Context, string) (oauth.WorkloadResourceAccessProjection, error) {
		return projection, failure
	}))
	if err != nil {
		t.Fatal(err)
	}
	r := oauth.ResourceVerifyRequest{AccessToken: "borrowed-access", Scope: "workload:read"}
	if _, err := v.Verify(context.Background(), r); err != nil {
		t.Fatal(err)
	}
	for _, mode := range []string{"refresh", "tenant", "owner", "workload", "client", "version", "issuer", "environment", "resource", "directory", "workload-namespace", "client-namespace", "global-version", "tenant-version", "workload-version", "client-authority", "missing-root", "missing-parent", "cycle", "depth", "future-read", "renewed-window", "expired", "missing-scope", "invalid-token", "outage"} {
		t.Run(mode, func(t *testing.T) {
			projection, failure = original, nil
			switch mode {
			case "refresh":
				projection.Kind = oauth.TokenRefresh
			case "tenant":
				projection.TenantID = "foreign"
			case "owner":
				projection.Owner, _ = oauth.NewPlatformOwner("foreign")
			case "workload":
				projection.WorkloadID = "foreign"
			case "client":
				projection.ClientID = "foreign"
			case "version":
				projection.ClientVersion++
			case "issuer":
				projection.Issuer, _ = oauth.NewIssuer("https://foreign.example")
			case "environment":
				projection.Environment = "foreign"
			case "resource":
				projection.Resource = "https://foreign.example"
			case "directory":
				projection.GlobalAuthorityID = "foreign"
			case "workload-namespace":
				projection.PolicyNamespace = "foreign"
			case "client-namespace":
				projection.ClientPolicyNamespace = "foreign"
			case "global-version":
				projection.GlobalVersion = 0
			case "tenant-version":
				projection.TenantVersion = 0
			case "workload-version":
				projection.WorkloadAuthorizationVersion = 0
			case "client-authority":
				projection.ClientAuthorizationVersion++
			case "missing-root":
				projection.Lineage.RootID = ""
			case "missing-parent":
				projection.Lineage.ParentID = ""
			case "cycle":
				projection.Lineage.ParentID = projection.Lineage.TokenID
			case "depth":
				projection.Lineage.Depth = 5
			case "future-read":
				projection.ReadStartedAt = now.Add(time.Second)
			case "renewed-window":
				projection.ValidUntil = now.Add(21 * time.Second)
			case "expired":
				projection.TokenExpiresAt = now
			case "missing-scope":
				projection.Scopes = []string{"workload:write"}
			case "invalid-token":
				failure = oauth.ErrInvalidResourceToken
			case "outage":
				failure = errors.New("owner unavailable")
			}
			p, err := v.Verify(context.Background(), r)
			if err == nil || p.WorkloadID() != "" || p.ClientID() != "" || p.Lineage().RootID != "" || p.RequireScope(r.Scope) == nil {
				t.Fatal("fresh invalid or failed read exposed machine authority", err)
			}
			if mode == "outage" && !errors.Is(err, oauth.ErrUnavailable) {
				t.Fatal("owner outage was not unavailable", err)
			}
			if mode == "invalid-token" && !errors.Is(err, oauth.ErrInvalidResourceToken) {
				t.Fatal("withdrawn token was not denied", err)
			}
		})
	}
	projection, failure = original, nil
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if p, err := v.Verify(ctx, r); !errors.Is(err, context.Canceled) || p.WorkloadID() != "" {
		t.Fatal("cancelled call disclosed machine principal", err)
	}
	ctx, cancel = context.WithCancel(context.Background())
	late, err := oauth.NewWorkloadResourceVerifier(c, workloadResourceReader(func(context.Context, string) (oauth.WorkloadResourceAccessProjection, error) {
		cancel()
		return original, nil
	}))
	if err != nil {
		t.Fatal(err)
	}
	if p, err := late.Verify(ctx, r); !errors.Is(err, context.Canceled) || p.WorkloadID() != "" {
		t.Fatal("late cancellation disclosed machine principal", err)
	}
}

func TestWorkloadResourceVerifierRootAndOriginalReadBudget(t *testing.T) {
	now := time.Now().UTC()
	c, projection := workloadResourcePolicy(&now)
	projection.Lineage = oauth.WorkloadResourceLineage{GrantID: "grant", GrantVersion: 1, RootID: "root", RootVersion: 1, TokenID: "root"}
	projection.ReadStartedAt = now.Add(-19 * time.Second)
	projection.ValidUntil = projection.ReadStartedAt.Add(20 * time.Second)
	v, err := oauth.NewWorkloadResourceVerifier(c, workloadResourceReader(func(context.Context, string) (oauth.WorkloadResourceAccessProjection, error) { return projection, nil }))
	if err != nil {
		t.Fatal(err)
	}
	p, err := v.Verify(context.Background(), oauth.ResourceVerifyRequest{AccessToken: "root-access", Scope: "workload:read"})
	if err != nil || p.Lineage() != projection.Lineage || p.ValidUntil() != projection.ValidUntil {
		t.Fatal("root custody or earliest read start was replaced", err)
	}
	now = projection.ValidUntil
	if p.RequireScope("workload:read") == nil {
		t.Fatal("late read extended original authority budget")
	}
}
