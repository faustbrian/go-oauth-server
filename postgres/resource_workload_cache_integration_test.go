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

func nativeWorkloadCachePolicy() oauth.ResourceCachePolicy {
	return oauth.ResourceCachePolicy{Capacity: 4, ClockUncertainty: time.Second, DecisionRaceBudget: time.Second}
}

func workloadCacheObservedPool(t *testing.T, f workloadNativeFixture) (*database.Pool, *resourceCacheSQLCounter, func()) {
	t.Helper()
	original := f.pool.Raw().Config().ConnConfig
	counter := &resourceCacheSQLCounter{}
	pool, err := database.Connect(f.ctx, database.Config{DSN: original.ConnString(), MaxConns: 2, Configure: func(c *database.PoolConfig) error {
		c.ConnConfig.Database = original.Database
		c.ConnConfig.RuntimeParams = maps.Clone(original.RuntimeParams)
		c.ConnConfig.Tracer = counter
		return nil
	}})
	if err != nil {
		t.Fatal(err)
	}
	var once sync.Once
	closePool := func() {
		once.Do(func() {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			if err := pool.Close(ctx); err != nil {
				t.Error("owned workload observer pool cleanup failed", err)
			}
		})
	}
	t.Cleanup(closePool)
	var actual string
	if err := pool.Raw().QueryRow(f.ctx, `SELECT current_database()`).Scan(&actual); err != nil || actual != original.Database {
		t.Fatal("workload observer selected another fixture database", err)
	}
	return pool, counter, closePool
}

func TestNativeWorkloadResourceCacheWarmWithdrawalAndAbsoluteExpiry(t *testing.T) {
	for _, withdrawal := range []string{"root", "parent", "global", "tenant", "workload", "client"} {
		t.Run(withdrawal, func(t *testing.T) {
			f := exchangeFixture(t)
			chain := issueWorkloadResourceChain(t, f)
			pool, counter, _ := workloadCacheObservedPool(t, f)
			clock := &resourceCacheTestClock{}
			policy := nativeWorkloadResourcePolicy(f)
			policy.Clock = clock
			v, err := oauthpostgres.NewCachedWorkloadResourceVerifier(pool, f.config, f.keys, policy, nativeWorkloadCachePolicy())
			if err != nil {
				t.Fatal(err)
			}
			strict, err := oauthpostgres.NewWorkloadResourceVerifier(f.pool, f.config, f.keys, nativeWorkloadResourcePolicy(f))
			if err != nil {
				t.Fatal(err)
			}
			request := oauth.ResourceVerifyRequest{AccessToken: chain.child, Scope: "workload:read"}
			original, err := v.Verify(f.ctx, request)
			if err != nil || original.Lineage().Depth != 2 || original.WorkloadID() != f.client.Workload.ID() || original.ClientID() != f.client.ID || original.TenantID() != f.client.Workload.TenantID() || original.ValidUntil().After(original.ReadStartedAt().Add(20*time.Second)) || original.ValidUntil().After(chain.expires) {
				t.Fatal("actual narrowed machine custody lost original identity or deadline", err)
			}
			if p, err := v.Verify(f.ctx, oauth.ResourceVerifyRequest{AccessToken: chain.child, Scope: "workload:write"}); !errors.Is(err, oauth.ErrInvalidScope) || p.WorkloadID() != "" {
				t.Fatal("cached read decision restored the root write scope", err)
			}
			coldQueries := counter.queries.Load()
			if coldQueries < 2 {
				t.Fatal("cold workload verification never read native owners")
			}
			switch withdrawal {
			case "root", "parent":
				token := chain.root
				if withdrawal == "parent" {
					token = chain.parent
				}
				_, err = chain.service.Revoke(f.ctx, oauth.RevokeRequest{ClientID: f.client.ID, ClientAuthentication: f.credential, Token: token, Network: "192.0.2.1"})
			case "global":
				_, err = f.pool.Raw().Exec(f.ctx, `UPDATE identity.global_authorities SET version=version+1 WHERE authority_id=$1`, f.config.WorkloadAuthority.GlobalAuthorityID)
			case "tenant":
				_, err = f.pool.Raw().Exec(f.ctx, `UPDATE identity.tenant_authorities SET enabled=false WHERE tenant_id=$1`, string(f.client.Workload.TenantID()))
			case "workload", "client":
				namespace, subject := f.config.WorkloadAuthority.PolicyNamespace, f.client.Workload.ID()
				if withdrawal == "client" {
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
				t.Fatal("actual workload authority withdrawal failed", err)
			}
			requireDeniedWorkloadResource(t, strict, f.ctx, chain.child, oauth.ErrInvalidResourceToken)
			for range 3 {
				warm, err := v.Verify(f.ctx, request)
				if err != nil || warm.Lineage() != original.Lineage() || warm.ValidUntil() != original.ValidUntil() || warm.ReadStartedAt() != original.ReadStartedAt() || warm.RequireScope(request.Scope) != nil {
					t.Fatal("warm evidence consulted withdrawal or renewed original authority", err)
				}
			}
			if counter.queries.Load() != coldQueries {
				t.Fatal("warm machine decision consulted a primary authority")
			}
			clock.at(original.ValidUntil())
			if original.RequireScope(request.Scope) == nil {
				t.Fatal("copied machine evidence outlived its original deadline")
			}
			requireDeniedWorkloadResource(t, v, f.ctx, chain.child, oauth.ErrInvalidResourceToken)
			if counter.queries.Load() <= coldQueries {
				t.Fatal("expired machine decision did not read current withdrawal")
			}
			clock.at(original.ReadStartedAt().Add(time.Second))
			requireDeniedWorkloadResource(t, v, f.ctx, chain.child, oauth.ErrInvalidResourceToken)
		})
	}
}

func TestNativeWorkloadResourceCacheWarmOutageAndFailedRefreshCannotRevive(t *testing.T) {
	for _, limit := range []string{"evidence", "token"} {
		t.Run(limit, func(t *testing.T) {
			testNativeWorkloadResourceCacheOutageExpiry(t, limit)
		})
	}
}

func testNativeWorkloadResourceCacheOutageExpiry(t *testing.T, limit string) {
	t.Helper()
	f := exchangeFixture(t)
	if limit == "token" {
		var err error
		f.client.Workload, err = oauth.NewWorkload(f.client.Workload.TenantID(), f.client.Workload.ID(), 4*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		f.config.Protocol.Clients = []oauth.Client{f.client}
	}
	chain := issueWorkloadResourceChain(t, f)
	pool, counter, closePool := workloadCacheObservedPool(t, f)
	clock := &resourceCacheTestClock{}
	policy := nativeWorkloadResourcePolicy(f)
	policy.Clock = clock
	v, err := oauthpostgres.NewCachedWorkloadResourceVerifier(pool, f.config, f.keys, policy, nativeWorkloadCachePolicy())
	if err != nil {
		t.Fatal(err)
	}
	request := oauth.ResourceVerifyRequest{AccessToken: chain.child, Scope: "workload:read"}
	original, err := v.Verify(f.ctx, request)
	if err != nil {
		t.Fatal("actual machine token cold verification failed", err)
	}
	if limit == "token" && !original.ValidUntil().Equal(chain.expires) {
		t.Fatal("native cache failed to conserve the earlier actual token expiry")
	}
	queries := counter.queries.Load()
	closePool()
	for range 3 {
		warm, err := v.Verify(f.ctx, request)
		if err != nil || warm.Lineage() != original.Lineage() || warm.ValidUntil() != original.ValidUntil() || warm.RequireScope(request.Scope) != nil {
			t.Fatal("warm outage needed primary authority or renewed evidence", err)
		}
	}
	if counter.queries.Load() != queries {
		t.Fatal("warm outage attempted primary-owner queries")
	}
	ctx, cancel := context.WithCancel(f.ctx)
	cancel()
	requireDeniedWorkloadResource(t, v, ctx, chain.child, context.Canceled)
	for _, other := range []oauth.ResourceVerifyRequest{{AccessToken: chain.child, Scope: "workload:write"}, {AccessToken: chain.root, Scope: request.Scope}} {
		if p, err := v.Verify(f.ctx, other); !errors.Is(err, oauth.ErrUnavailable) || p.WorkloadID() != "" {
			t.Fatal("warm outage crossed exact token or scope", err)
		}
	}
	clock.at(original.ValidUntil())
	requireDeniedWorkloadResource(t, v, f.ctx, chain.child, oauth.ErrUnavailable)
	clock.at(original.ReadStartedAt().Add(time.Second))
	requireDeniedWorkloadResource(t, v, f.ctx, chain.child, oauth.ErrUnavailable)
}

func TestNativeWorkloadResourceCacheDelayedReadKeepsOriginalDeadline(t *testing.T) {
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
			t.Error("owned delayed-cache pool cleanup failed", err)
		}
	}()
	clock := &resourceCacheTestClock{}
	policy := nativeWorkloadResourcePolicy(f)
	policy.Clock = clock
	v, err := oauthpostgres.NewCachedWorkloadResourceVerifier(pool, f.config, f.keys, policy, nativeWorkloadCachePolicy())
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
	request := oauth.ResourceVerifyRequest{AccessToken: chain.child, Scope: "workload:read"}
	beforeRead := time.Now().UTC()
	go func() {
		p, err := v.Verify(ctx, request)
		finished <- result{p: p, err: err}
	}()
	select {
	case <-gate.reached:
	case early := <-finished:
		joined = true
		t.Fatal("cached cold read did not reach the actual native gate", early.err)
	case <-f.ctx.Done():
		t.Fatal(f.ctx.Err())
	}
	atGate := time.Now().UTC()
	timer := time.NewTimer(300 * time.Millisecond)
	defer timer.Stop()
	select {
	case <-timer.C:
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	releasedAt := time.Now().UTC()
	release()
	out := <-finished
	joined = true
	if out.err != nil || out.p.RequireScope(request.Scope) != nil {
		t.Fatal("actual delayed native read failed", out.err)
	}
	deadline := out.p.ValidUntil()
	if deadline.Before(beforeRead.Add(20*time.Second)) || deadline.After(atGate.Add(20*time.Second)) || !deadline.Before(releasedAt.Add(20*time.Second)) || deadline.After(out.p.ReadStartedAt().Add(20*time.Second)) {
		t.Fatal("cache minted a fresh post-read twenty-second deadline")
	}
	warm, err := v.Verify(f.ctx, request)
	if err != nil || warm.ValidUntil() != deadline || warm.ReadStartedAt() != out.p.ReadStartedAt() || warm.Lineage() != out.p.Lineage() {
		t.Fatal("warm delayed decision renewed its original observation", err)
	}
	clock.at(deadline)
	if out.p.RequireScope(request.Scope) == nil || warm.RequireScope(request.Scope) == nil {
		t.Fatal("copied cached decision exceeded the original native deadline")
	}
}
