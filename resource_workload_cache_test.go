package oauthserver_test

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	oauth "github.com/faustbrian/go-oauth-server"
)

func workloadCachePolicy() oauth.ResourceCachePolicy {
	return oauth.ResourceCachePolicy{Capacity: 2, ClockUncertainty: time.Second, DecisionRaceBudget: time.Second}
}

func TestWorkloadResourceCachePreservesOriginalWindowAndTokenExpiry(t *testing.T) {
	for _, limit := range []string{"original-read", "token"} {
		t.Run(limit, func(t *testing.T) {
			now := time.Now().UTC()
			c, projection := workloadResourcePolicy(&now)
			projection.ReadStartedAt = now.Add(-5 * time.Second)
			projection.ValidUntil = projection.ReadStartedAt.Add(20 * time.Second)
			projection.TokenExpiresAt = now.Add(time.Minute)
			deadline := projection.ValidUntil
			if limit == "token" {
				projection.TokenExpiresAt = now.Add(time.Second)
				deadline = projection.TokenExpiresAt
			}
			reads := 0
			v, err := oauth.NewCachedWorkloadResourceVerifier(c, workloadResourceReader(func(context.Context, string) (oauth.WorkloadResourceAccessProjection, error) {
				reads++
				if reads > 1 {
					return oauth.WorkloadResourceAccessProjection{}, oauth.ErrUnavailable
				}
				return projection, nil
			}), workloadCachePolicy())
			if err != nil {
				t.Fatal(err)
			}
			r := oauth.ResourceVerifyRequest{AccessToken: "machine-custody", Scope: "workload:read"}
			original, err := v.Verify(context.Background(), r)
			if err != nil || original.ReadStartedAt() != projection.ReadStartedAt || original.ValidUntil() != deadline || original.Lineage() != projection.Lineage {
				t.Fatal("cached machine decision changed original read, lineage or expiry", err)
			}
			now = deadline.Add(-time.Nanosecond)
			if warm, err := v.Verify(context.Background(), r); err != nil || warm.ValidUntil() != deadline || warm.Lineage() != original.Lineage() || reads != 1 || warm.RequireScope(r.Scope) != nil {
				t.Fatal("warm decision renewed evidence or needed a primary read", err)
			}
			now = deadline
			if p, err := v.Verify(context.Background(), r); !errors.Is(err, oauth.ErrUnavailable) || p.WorkloadID() != "" || p.Lineage().RootID != "" || reads != 2 {
				t.Fatal("expired refresh disclosed machine authority", err)
			}
			now = projection.ReadStartedAt.Add(time.Second)
			if p, err := v.Verify(context.Background(), r); !errors.Is(err, oauth.ErrUnavailable) || p.WorkloadID() != "" || reads != 3 {
				t.Fatal("observed-expired snapshot revived after failed refresh and clock rollback", err)
			}
		})
	}
}

func TestWorkloadResourceCacheExactScopeTokenPolicyAndStrictDefault(t *testing.T) {
	now := time.Now().UTC()
	c, projection := workloadResourcePolicy(&now)
	reads := 0
	reader := workloadResourceReader(func(context.Context, string) (oauth.WorkloadResourceAccessProjection, error) {
		reads++
		if reads != 1 {
			return oauth.WorkloadResourceAccessProjection{}, oauth.ErrUnavailable
		}
		return projection, nil
	})
	v, err := oauth.NewCachedWorkloadResourceVerifier(c, reader, workloadCachePolicy())
	if err != nil {
		t.Fatal(err)
	}
	r := oauth.ResourceVerifyRequest{AccessToken: "machine-custody", Scope: "workload:read"}
	if _, err := v.Verify(context.Background(), r); err != nil {
		t.Fatal(err)
	}
	for _, other := range []oauth.ResourceVerifyRequest{{AccessToken: r.AccessToken, Scope: "workload:write"}, {AccessToken: "other-machine-custody", Scope: r.Scope}} {
		if p, err := v.Verify(context.Background(), other); !errors.Is(err, oauth.ErrUnavailable) || p.WorkloadID() != "" {
			t.Fatal("warm evidence crossed exact token or demanded scope", err)
		}
	}
	foreign := c
	foreign.WorkloadID = "other-workload"
	other, err := oauth.NewCachedWorkloadResourceVerifier(foreign, reader, workloadCachePolicy())
	if err != nil {
		t.Fatal(err)
	}
	if p, err := other.Verify(context.Background(), r); !errors.Is(err, oauth.ErrUnavailable) || p.WorkloadID() != "" {
		t.Fatal("separate machine policy inherited a warm decision", err)
	}
	strict, err := oauth.NewWorkloadResourceVerifier(c, reader)
	if err != nil {
		t.Fatal(err)
	}
	if p, err := strict.Verify(context.Background(), r); !errors.Is(err, oauth.ErrUnavailable) || p.WorkloadID() != "" {
		t.Fatal("unchanged strict constructor inherited cached evidence", err)
	}
	if text := fmt.Sprintf("%+v %#v", v, v); strings.Contains(text, r.AccessToken) || strings.Contains(text, "worker") {
		t.Fatal("cached verifier formatting disclosed custody or machine correlation")
	}
}

func TestWorkloadResourceCacheWarmFencesCancellationExpiryAndRollback(t *testing.T) {
	for _, change := range []string{"cancel", "expiry", "rollback"} {
		t.Run(change, func(t *testing.T) {
			now := time.Now().UTC()
			c, projection := workloadResourcePolicy(&now)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			warm, clockCalls, reads := false, 0, 0
			c.Clock = clockFunc(func() time.Time {
				if warm {
					clockCalls++
				}
				if clockCalls == 2 {
					switch change {
					case "cancel":
						cancel()
					case "expiry":
						now = projection.TokenExpiresAt
					case "rollback":
						now = projection.ReadStartedAt.Add(-time.Nanosecond)
					}
				}
				return now
			})
			v, err := oauth.NewCachedWorkloadResourceVerifier(c, workloadResourceReader(func(context.Context, string) (oauth.WorkloadResourceAccessProjection, error) {
				reads++
				if reads > 1 {
					return oauth.WorkloadResourceAccessProjection{}, oauth.ErrUnavailable
				}
				return projection, nil
			}), workloadCachePolicy())
			if err != nil {
				t.Fatal(err)
			}
			r := oauth.ResourceVerifyRequest{AccessToken: "machine-custody", Scope: "workload:read"}
			if _, err := v.Verify(ctx, r); err != nil {
				t.Fatal(err)
			}
			warm = true
			if p, err := v.Verify(ctx, r); err == nil || p.WorkloadID() != "" || reads != 1 {
				t.Fatal("late warm decision fence returned machine authority", err)
			} else if change == "cancel" && !errors.Is(err, context.Canceled) {
				t.Fatal("late cancellation was lost", err)
			}
			if change != "cancel" {
				warm = false
				now = projection.ReadStartedAt.Add(time.Second)
				if p, err := v.Verify(context.Background(), r); !errors.Is(err, oauth.ErrUnavailable) || p.WorkloadID() != "" || reads != 2 {
					t.Fatal("terminal clock fence left reusable positive evidence", err)
				}
			}
		})
	}
}

func TestWorkloadResourceCacheColdReturnExpiryIsTerminal(t *testing.T) {
	now := time.Now().UTC()
	c, projection := workloadResourcePolicy(&now)
	clockCalls, reads := 0, 0
	c.Clock = clockFunc(func() time.Time {
		clockCalls++
		if clockCalls == 3 {
			now = projection.TokenExpiresAt
		}
		return now
	})
	v, err := oauth.NewCachedWorkloadResourceVerifier(c, workloadResourceReader(func(context.Context, string) (oauth.WorkloadResourceAccessProjection, error) {
		reads++
		if reads > 1 {
			return oauth.WorkloadResourceAccessProjection{}, oauth.ErrUnavailable
		}
		return projection, nil
	}), workloadCachePolicy())
	if err != nil {
		t.Fatal(err)
	}
	r := oauth.ResourceVerifyRequest{AccessToken: "machine-custody", Scope: "workload:read"}
	if p, err := v.Verify(context.Background(), r); !errors.Is(err, oauth.ErrInvalidResourceToken) || p.WorkloadID() != "" {
		t.Fatal("cold return omitted the post-storage expiry fence", err)
	}
	now = projection.ReadStartedAt.Add(time.Second)
	if p, err := v.Verify(context.Background(), r); !errors.Is(err, oauth.ErrUnavailable) || p.WorkloadID() != "" || reads != 2 {
		t.Fatal("cold expired fill survived clock rollback", err)
	}
}

func TestWorkloadResourceCacheCapacityAndConcurrentWarmReads(t *testing.T) {
	now := time.Now().UTC()
	c, projection := workloadResourcePolicy(&now)
	var reads atomic.Int64
	v, err := oauth.NewCachedWorkloadResourceVerifier(c, workloadResourceReader(func(context.Context, string) (oauth.WorkloadResourceAccessProjection, error) {
		if reads.Add(1) > 2 {
			return oauth.WorkloadResourceAccessProjection{}, oauth.ErrUnavailable
		}
		return projection, nil
	}), oauth.ResourceCachePolicy{Capacity: 1, ClockUncertainty: time.Second, DecisionRaceBudget: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	r := oauth.ResourceVerifyRequest{AccessToken: "first-machine-custody", Scope: "workload:read"}
	if _, err := v.Verify(context.Background(), r); err != nil {
		t.Fatal(err)
	}
	var group sync.WaitGroup
	for range 16 {
		group.Go(func() {
			if p, err := v.Verify(context.Background(), r); err != nil || p.Lineage() != projection.Lineage || p.RequireScope(r.Scope) != nil {
				t.Error("concurrent warm decision changed authority", err)
			}
		})
	}
	group.Wait()
	if reads.Load() != 1 {
		t.Fatal("concurrent warm calls consulted the reader")
	}
	if _, err := v.Verify(context.Background(), oauth.ResourceVerifyRequest{AccessToken: "second-machine-custody", Scope: r.Scope}); err != nil {
		t.Fatal(err)
	}
	if p, err := v.Verify(context.Background(), r); !errors.Is(err, oauth.ErrUnavailable) || p.WorkloadID() != "" || reads.Load() != 3 {
		t.Fatal("capacity did not evict the earlier exact decision", err)
	}
}

func TestWorkloadResourceCacheRequiresExplicitBoundedPolicy(t *testing.T) {
	now := time.Now().UTC()
	c, projection := workloadResourcePolicy(&now)
	r := workloadResourceReader(func(context.Context, string) (oauth.WorkloadResourceAccessProjection, error) { return projection, nil })
	for _, cache := range []oauth.ResourceCachePolicy{{}, {Capacity: -1}, {Capacity: 4097}, {Capacity: 1}, {ClockUncertainty: time.Second}, {Capacity: 1, ClockUncertainty: 9 * time.Second, DecisionRaceBudget: time.Second}, {Capacity: 1, ClockUncertainty: time.Second, DecisionRaceBudget: -time.Second}} {
		if _, err := oauth.NewCachedWorkloadResourceVerifier(c, r, cache); !errors.Is(err, oauth.ErrInvalidRequest) {
			t.Fatal("missing or unbounded cache deployment policy admitted", err)
		}
	}
	if _, err := oauth.NewCachedWorkloadResourceVerifier(c, r, oauth.ResourceCachePolicy{Capacity: 1, ClockUncertainty: 4 * time.Second, DecisionRaceBudget: 5 * time.Second}); err != nil {
		t.Fatal("exact ten-second deployment reserve was rejected", err)
	}
}
