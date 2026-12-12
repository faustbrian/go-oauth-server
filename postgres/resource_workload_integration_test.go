//go:build integration && oauthflow

package oauthpostgres_test

import (
	"context"
	"errors"
	"maps"
	"sync"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	authority "github.com/faustbrian/go-authorization/v3/postgres"
	oauth "github.com/faustbrian/go-oauth-server"
	oauthpostgres "github.com/faustbrian/go-oauth-server/postgres"
	database "github.com/faustbrian/go-postgres"
)

func nativeWorkloadResourcePolicy(f workloadNativeFixture) oauth.WorkloadResourceVerificationConfig {
	return oauth.WorkloadResourceVerificationConfig{Issuer: f.config.Protocol.Issuer, Environment: f.config.Protocol.Environment, TenantID: f.client.Workload.TenantID(), Owner: f.client.Owner, WorkloadID: f.client.Workload.ID(), ClientID: f.client.ID, ClientVersion: f.client.Version, Resource: f.client.Resource, Scopes: f.config.Protocol.Scopes, GlobalAuthorityID: f.config.WorkloadAuthority.GlobalAuthorityID, PolicyNamespace: f.config.WorkloadAuthority.PolicyNamespace, ClientPolicyNamespace: f.config.WorkloadExchangeClientNamespace, Clock: f.config.Protocol.Clock, MaximumDuration: f.config.Protocol.MaximumDuration}
}

type nativeWorkloadResourceChain struct {
	service             *oauth.Service
	root, parent, child string
	expires             time.Time
}

func issueWorkloadResourceChain(t *testing.T, f workloadNativeFixture) nativeWorkloadResourceChain {
	t.Helper()
	service, err := oauthpostgres.NewService(f.pool, f.config, f.keys)
	if err != nil {
		t.Fatal(err)
	}
	original, err := service.Token(f.ctx, workloadRequest(f))
	if err != nil {
		t.Fatal("actual Basic workload issuance failed", err)
	}
	root, err := original.AccessToken.Reveal()
	if err != nil {
		t.Fatal(err)
	}
	parent, err := service.Token(f.ctx, exchangeRequest(f, root, []string{"workload:read"}))
	if err != nil {
		t.Fatal("actual native narrowing failed", err)
	}
	parentWire, err := parent.AccessToken.Reveal()
	if err != nil {
		t.Fatal(err)
	}
	child, err := service.Token(f.ctx, exchangeRequest(f, parentWire, []string{"workload:read"}))
	if err != nil {
		t.Fatal("actual native descendant exchange failed", err)
	}
	childWire, err := child.AccessToken.Reveal()
	if err != nil {
		t.Fatal(err)
	}
	return nativeWorkloadResourceChain{service: service, root: root, parent: parentWire, child: childWire, expires: original.ExpiresAt}
}

func requireDeniedWorkloadResource(t *testing.T, v *oauth.WorkloadResourceVerifier, ctx context.Context, token string, want error) {
	t.Helper()
	p, err := v.Verify(ctx, oauth.ResourceVerifyRequest{AccessToken: token, Scope: "workload:read"})
	if !errors.Is(err, want) || p.WorkloadID() != "" || p.ClientID() != "" || p.Lineage().RootID != "" || p.RequireScope("workload:read") == nil {
		t.Fatal("failed native machine read returned authority", err)
	}
}

func TestNativeWorkloadResourceVerifiesActualNarrowedLineage(t *testing.T) {
	f := exchangeFixture(t)
	chain := issueWorkloadResourceChain(t, f)
	policy := nativeWorkloadResourcePolicy(f)
	v, err := oauthpostgres.NewWorkloadResourceVerifier(f.pool, f.config, f.keys, policy)
	if err != nil {
		t.Fatal(err)
	}
	var principals []oauth.WorkloadResourcePrincipal
	for depth, token := range []string{chain.root, chain.parent, chain.child} {
		p, err := v.Verify(f.ctx, oauth.ResourceVerifyRequest{AccessToken: token, Scope: "workload:read"})
		if err != nil || p.Owner() != f.client.Owner || p.WorkloadID() != f.client.Workload.ID() || p.ClientID() != f.client.ID || p.ClientVersion() != f.client.Version || p.TenantID() != f.client.Workload.TenantID() || p.Resource() != f.client.Resource || p.Lineage().Depth != uint8(depth) || p.ValidUntil().After(p.ReadStartedAt().Add(20*time.Second)) || p.ValidUntil().After(chain.expires) || p.RequireScope("workload:read") != nil {
			t.Fatal("actual workload token lost owner, caller, tenant, scope or lineage", depth, err)
		}
		principals = append(principals, p)
	}
	root, parent, child := principals[0].Lineage(), principals[1].Lineage(), principals[2].Lineage()
	if root.RootID != root.TokenID || root.ParentID != "" || parent.RootID != root.TokenID || parent.ParentID != root.TokenID || child.RootID != root.TokenID || child.ParentID != parent.TokenID || child.GrantID != root.GrantID || child.GrantVersion != root.GrantVersion || child.RootVersion != root.RootVersion || child.ParentVersion != 1 {
		t.Fatal("resource principal reconstructed rather than preserved native lineage")
	}
	if principals[2].RequireScope("workload:write") == nil {
		t.Fatal("machine decision broadened beyond exact required scope")
	}
	if p, err := v.Verify(f.ctx, oauth.ResourceVerifyRequest{AccessToken: chain.child, Scope: "workload:write"}); !errors.Is(err, oauth.ErrInvalidScope) || p.WorkloadID() != "" {
		t.Fatal("narrowed descendant regained root write scope", err)
	}
	for _, change := range []func(*oauth.WorkloadResourceVerificationConfig){
		func(p *oauth.WorkloadResourceVerificationConfig) { p.TenantID = "foreign" },
		func(p *oauth.WorkloadResourceVerificationConfig) { p.WorkloadID = "foreign" },
		func(p *oauth.WorkloadResourceVerificationConfig) { p.Owner, _ = oauth.NewPlatformOwner("foreign") },
		func(p *oauth.WorkloadResourceVerificationConfig) { p.ClientVersion++ },
		func(p *oauth.WorkloadResourceVerificationConfig) { p.Resource = "https://foreign.example" },
		func(p *oauth.WorkloadResourceVerificationConfig) { p.GlobalAuthorityID = "foreign" },
		func(p *oauth.WorkloadResourceVerificationConfig) { p.PolicyNamespace = "foreign" },
		func(p *oauth.WorkloadResourceVerificationConfig) { p.ClientPolicyNamespace = "foreign" },
	} {
		foreign := policy
		change(&foreign)
		if _, err := oauthpostgres.NewWorkloadResourceVerifier(f.pool, f.config, f.keys, foreign); !errors.Is(err, oauth.ErrInvalidRequest) {
			t.Fatal("native composition silently retargeted machine authority", err)
		}
	}
	foreignClient, _ := addExchangeClient(t, &f, "other-resource-machine")
	foreignPolicy := policy
	foreignPolicy.ClientID, foreignPolicy.ClientVersion = foreignClient.ID, foreignClient.Version
	foreignVerifier, err := oauthpostgres.NewWorkloadResourceVerifier(f.pool, f.config, f.keys, foreignPolicy)
	if err != nil {
		t.Fatal(err)
	}
	requireDeniedWorkloadResource(t, foreignVerifier, f.ctx, chain.child, oauth.ErrInvalidResourceToken)
}

func TestNativeWorkloadResourceParentAndRootRevocationDenyFreshReads(t *testing.T) {
	for _, ancestor := range []string{"parent", "root"} {
		t.Run(ancestor, func(t *testing.T) {
			f := exchangeFixture(t)
			chain := issueWorkloadResourceChain(t, f)
			v, err := oauthpostgres.NewWorkloadResourceVerifier(f.pool, f.config, f.keys, nativeWorkloadResourcePolicy(f))
			if err != nil {
				t.Fatal(err)
			}
			if _, err := v.Verify(f.ctx, oauth.ResourceVerifyRequest{AccessToken: chain.child, Scope: "workload:read"}); err != nil {
				t.Fatal("positive descendant control failed", err)
			}
			token := chain.parent
			if ancestor == "root" {
				token = chain.root
			}
			if _, err := chain.service.Revoke(f.ctx, oauth.RevokeRequest{ClientID: f.client.ID, ClientAuthentication: f.credential, Token: token, Network: "192.0.2.1"}); err != nil {
				t.Fatal("actual ancestor revocation failed", err)
			}
			requireDeniedWorkloadResource(t, v, f.ctx, chain.child, oauth.ErrInvalidResourceToken)
		})
	}
}

func TestNativeWorkloadResourceCurrentDirectoryWorkloadAndClientWithdrawal(t *testing.T) {
	for _, owner := range []string{"global", "tenant", "workload", "client"} {
		t.Run(owner, func(t *testing.T) {
			f := exchangeFixture(t)
			chain := issueWorkloadResourceChain(t, f)
			v, err := oauthpostgres.NewWorkloadResourceVerifier(f.pool, f.config, f.keys, nativeWorkloadResourcePolicy(f))
			if err != nil {
				t.Fatal(err)
			}
			if _, err := v.Verify(f.ctx, oauth.ResourceVerifyRequest{AccessToken: chain.child, Scope: "workload:read"}); err != nil {
				t.Fatal("positive authority control failed", err)
			}
			switch owner {
			case "global":
				_, err = f.pool.Raw().Exec(f.ctx, `UPDATE identity.global_authorities SET version=version+1 WHERE authority_id=$1`, f.config.WorkloadAuthority.GlobalAuthorityID)
			case "tenant":
				_, err = f.pool.Raw().Exec(f.ctx, `UPDATE identity.tenant_authorities SET enabled=false WHERE tenant_id=$1`, string(f.client.Workload.TenantID()))
			default:
				namespace, subject := f.config.WorkloadAuthority.PolicyNamespace, f.client.Workload.ID()
				if owner == "client" {
					namespace, subject = f.config.WorkloadExchangeClientNamespace, f.client.ID
				}
				tx, beginErr := f.pool.Raw().Begin(f.ctx)
				if beginErr != nil {
					t.Fatal(beginErr)
				}
				defer tx.Rollback(f.ctx)
				_, err = authority.AdvanceAuthority(f.ctx, tx, authority.AuthorityScope{TenantID: authorization.TenantID(f.client.Workload.TenantID()), PolicyNamespace: namespace, SubjectID: authorization.SubjectID(subject)}, 1, time.Second)
				if err == nil {
					err = tx.Commit(f.ctx)
				}
			}
			if err != nil {
				t.Fatal("actual current authority withdrawal failed", err)
			}
			for _, token := range []string{chain.root, chain.child} {
				requireDeniedWorkloadResource(t, v, f.ctx, token, oauth.ErrInvalidResourceToken)
			}
		})
	}
}

func TestNativeWorkloadResourceOutageCancellationAndExpiry(t *testing.T) {
	f := exchangeFixture(t)
	chain := issueWorkloadResourceChain(t, f)
	v, err := oauthpostgres.NewWorkloadResourceVerifier(f.pool, f.config, f.keys, nativeWorkloadResourcePolicy(f))
	if err != nil {
		t.Fatal(err)
	}
	before := nativeWorkloadResourceCounts(t, f)
	if _, err := v.Verify(f.ctx, oauth.ResourceVerifyRequest{AccessToken: chain.child, Scope: "workload:read"}); err != nil {
		t.Fatal("positive resource control failed", err)
	}
	ctx, cancel := context.WithCancel(f.ctx)
	cancel()
	requireDeniedWorkloadResource(t, v, ctx, chain.child, context.Canceled)
	for _, schema := range []string{"oauth_store", "identity"} {
		if _, err := f.pool.Raw().Exec(f.ctx, `ALTER SCHEMA `+schema+` RENAME TO workload_resource_unavailable`); err != nil {
			t.Fatal(err)
		}
		p, readErr := v.Verify(f.ctx, oauth.ResourceVerifyRequest{AccessToken: chain.child, Scope: "workload:read"})
		_, restoreErr := f.pool.Raw().Exec(f.ctx, `ALTER SCHEMA workload_resource_unavailable RENAME TO `+schema)
		if restoreErr != nil {
			t.Fatal("owned fixture schema restoration failed", restoreErr)
		}
		if !errors.Is(readErr, oauth.ErrUnavailable) || p.WorkloadID() != "" {
			t.Fatal("native owner outage reused prior positive authority", readErr)
		}
		if _, err := v.Verify(f.ctx, oauth.ResourceVerifyRequest{AccessToken: chain.child, Scope: "workload:read"}); err != nil {
			t.Fatal("availability recovery altered live token", err)
		}
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `ALTER TABLE public.authorization_subject_authorities RENAME TO workload_resource_unavailable_authority`); err != nil {
		t.Fatal(err)
	}
	p, readErr := v.Verify(f.ctx, oauth.ResourceVerifyRequest{AccessToken: chain.child, Scope: "workload:read"})
	if _, err := f.pool.Raw().Exec(f.ctx, `ALTER TABLE public.workload_resource_unavailable_authority RENAME TO authorization_subject_authorities`); err != nil {
		t.Fatal("owned authority table restoration failed", err)
	}
	if !errors.Is(readErr, oauth.ErrUnavailable) || p.WorkloadID() != "" {
		t.Fatal("native authorization outage reused prior positive authority", readErr)
	}
	if after := nativeWorkloadResourceCounts(t, f); before != after {
		t.Fatal("resource reads mutated native domain or protocol state")
	}

	short := f
	short.client.Workload, err = oauth.NewWorkload(f.client.Workload.TenantID(), f.client.Workload.ID(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	short.config.Protocol.Clients = []oauth.Client{short.client}
	expiring := issueWorkloadResourceChain(t, short)
	expiryVerifier, err := oauthpostgres.NewWorkloadResourceVerifier(short.pool, short.config, short.keys, nativeWorkloadResourcePolicy(short))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := expiryVerifier.Verify(short.ctx, oauth.ResourceVerifyRequest{AccessToken: expiring.child, Scope: "workload:read"}); err != nil {
		t.Fatal("short-lived actual descendant control failed", err)
	}
	timer := time.NewTimer(time.Until(expiring.expires) + time.Millisecond)
	defer timer.Stop()
	select {
	case <-timer.C:
	case <-f.ctx.Done():
		t.Fatal(f.ctx.Err())
	}
	requireDeniedWorkloadResource(t, expiryVerifier, short.ctx, expiring.child, oauth.ErrInvalidResourceToken)
}

func nativeWorkloadResourceCounts(t *testing.T, f workloadNativeFixture) string {
	t.Helper()
	var count string
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT concat_ws(':',(SELECT count(*) FROM oauth_store.artifacts),(SELECT count(*) FROM oauth_store.grants),(SELECT count(*) FROM oauth_store.effects),(SELECT count(*) FROM identity.commands),(SELECT count(*) FROM audit.records),(SELECT count(*) FROM public.outbox_messages))`).Scan(&count); err != nil {
		t.Fatal(err)
	}
	return count
}

func TestNativeWorkloadResourceLateFencesRetainOriginalReadBudget(t *testing.T) {
	for _, mode := range []string{"parent", "client", "cancel", "read-delay"} {
		t.Run(mode, func(t *testing.T) {
			f := exchangeFixture(t)
			chain := issueWorkloadResourceChain(t, f)
			gate := &resourceReadGate{reached: make(chan struct{}), proceed: make(chan struct{})}
			original := f.pool.Raw().Config().ConnConfig
			pool, err := database.Connect(f.ctx, database.Config{DSN: original.ConnString(), MaxConns: 2, Configure: func(c *database.PoolConfig) error {
				c.ConnConfig.Database = original.Database
				c.ConnConfig.RuntimeParams = maps.Clone(original.RuntimeParams)
				c.ConnConfig.Tracer = gate
				return nil
			}})
			if err != nil {
				t.Fatal(err)
			}
			defer func() {
				cleanup, stop := context.WithTimeout(context.Background(), 5*time.Second)
				defer stop()
				if err := pool.Close(cleanup); err != nil {
					t.Error("owned traced workload pool cleanup failed", err)
				}
			}()
			v, err := oauthpostgres.NewWorkloadResourceVerifier(pool, f.config, f.keys, nativeWorkloadResourcePolicy(f))
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithCancel(context.WithValue(f.ctx, resourceReadKey{}, true))
			type result struct {
				p   oauth.WorkloadResourcePrincipal
				err error
			}
			finished := make(chan result, 1)
			var once sync.Once
			release := func() { once.Do(func() { close(gate.proceed) }) }
			joined := false
			defer func() {
				cancel()
				release()
				if !joined {
					<-finished
				}
			}()
			beforeRead := time.Now().UTC()
			go func() {
				p, err := v.Verify(ctx, oauth.ResourceVerifyRequest{AccessToken: chain.child, Scope: "workload:read"})
				finished <- result{p: p, err: err}
			}()
			select {
			case <-gate.reached:
			case early := <-finished:
				joined = true
				t.Fatal("native verification did not reach actual late read", early.err)
			case <-f.ctx.Done():
				t.Fatal(f.ctx.Err())
			}
			atGate := time.Now().UTC()
			switch mode {
			case "parent":
				_, err = chain.service.Revoke(f.ctx, oauth.RevokeRequest{ClientID: f.client.ID, ClientAuthentication: f.credential, Token: chain.parent, Network: "192.0.2.1"})
			case "client":
				tx, beginErr := f.pool.Raw().Begin(f.ctx)
				if beginErr != nil {
					t.Fatal(beginErr)
				}
				defer tx.Rollback(f.ctx)
				_, err = authority.AdvanceAuthority(f.ctx, tx, authority.AuthorityScope{TenantID: authorization.TenantID(f.client.Workload.TenantID()), PolicyNamespace: f.config.WorkloadExchangeClientNamespace, SubjectID: authorization.SubjectID(f.client.ID)}, 1, time.Second)
				if err == nil {
					err = tx.Commit(f.ctx)
				}
			case "cancel":
				cancel()
			case "read-delay":
				timer := time.NewTimer(300 * time.Millisecond)
				defer timer.Stop()
				select {
				case <-timer.C:
				case <-ctx.Done():
					t.Fatal(ctx.Err())
				}
			}
			if err != nil {
				t.Fatal("late actual authority change failed", err)
			}
			releasedAt := time.Now().UTC()
			release()
			out := <-finished
			joined = true
			if mode == "read-delay" {
				if out.err != nil || out.p.RequireScope("workload:read") != nil || out.p.ValidUntil().Before(beforeRead.Add(20*time.Second)) || out.p.ValidUntil().After(atGate.Add(20*time.Second)) || !out.p.ValidUntil().Before(releasedAt.Add(20*time.Second)) {
					t.Fatal("delayed native read renewed its original authority budget", out.err)
				}
				return
			}
			want := oauth.ErrInvalidResourceToken
			if mode == "cancel" {
				want = context.Canceled
			}
			if !errors.Is(out.err, want) || out.p.WorkloadID() != "" || out.p.Lineage().RootID != "" || out.p.RequireScope("workload:read") == nil {
				t.Fatal("late current-authority change exposed machine principal", mode, out.err)
			}
		})
	}
}
