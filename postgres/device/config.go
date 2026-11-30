package devicepostgres

import (
	"fmt"
	"net/url"
	"slices"
	"strings"
	"time"

	oauth "github.com/faustbrian/go-oauth-server"
	postgres "github.com/faustbrian/go-oauth-server/postgres"
	"github.com/faustbrian/go-oauth-server/postgres/internal/deviceaccess"
	rate "github.com/faustbrian/go-rate-limit/v2"
	ratepg "github.com/faustbrian/go-rate-limit/v2/postgres"
)

// Config selects optional native device policy and versioned lookup keys.
// Retain configured old versions while a live or recoverable row uses them.
// Install MigrationSource or CompositionMigrationSource and the existing
// rate-limit owner's history before exposing device endpoints.
type Config struct {
	Policy                 oauth.DevicePolicy
	LookupKeys             []oauth.TokenDigestKey
	ActiveLookupKeyVersion uint32
}

func (Config) Format(f fmt.State, _ rune)   { _, _ = f.Write([]byte("DeviceConfig(redacted)")) }
func (Config) MarshalJSON() ([]byte, error) { return nil, oauth.ErrInvalidRequest }
func (Config) MarshalText() ([]byte, error) { return nil, oauth.ErrInvalidRequest }

// Store implements device-specific custody and admission while borrowing the
// existing OAuth transaction owner. It owns no pool, coordinator or goroutine.
type Store struct {
	core                     *postgres.DeviceBridge
	env                      postgres.DeviceEnvironment
	storage                  *storage
	config                   Config
	active                   oauth.TokenDigestKey
	rates                    *rate.Service
	lookupPolicy, pollPolicy rate.Policy
}

var _ oauth.DeviceStore = (*Store)(nil)

func (*Store) Format(f fmt.State, _ rune) {
	_, _ = f.Write([]byte("oauthpostgres.DeviceStore(redacted)"))
}
func (*Store) MarshalJSON() ([]byte, error) { return nil, oauth.ErrInvalidRequest }
func (*Store) MarshalText() ([]byte, error) { return nil, oauth.ErrInvalidRequest }

func deviceURI(wire, issuer string) bool {
	if len(wire) == 0 || len(wire) > 2048 || strings.ContainsAny(wire, "?#\\\r\n\x00") {
		return false
	}
	u, e := url.Parse(wire)
	base, b := url.Parse(issuer)
	return e == nil && b == nil && u.Scheme == "https" && u.Host == base.Host && u.User == nil && u.Opaque == "" && u.Path != "" && !strings.Contains(u.Host, "*")
}
func validDevicePolicy(p oauth.DevicePolicy, issuer string) bool {
	// The fixed canonical user code uses only RFC3986 section2.3 unreserved
	// characters; reject a complete-URI policy that can never fit before IO.
	if len(p.VerificationURI)+len("?user_code=BCDF-GHJK") > int(p.VerificationURICompleteBytes) {
		return false
	}
	return p.Enabled && postgres.DeviceText(string(p.TenantID), 128) && deviceURI(p.VerificationURI, issuer) && deviceURI(p.TokenEndpoint, issuer) && deviceURI(p.AuthorizationEndpoint, issuer) && p.VerificationURI != p.TokenEndpoint && p.VerificationURI != p.AuthorizationEndpoint && p.TokenEndpoint != p.AuthorizationEndpoint && p.TTL >= time.Minute && p.TTL <= 15*time.Minute && p.TTL%time.Second == 0 && p.PollInterval >= 5*time.Second && p.PollInterval <= 60*time.Second && p.PollInterval%time.Second == 0 && p.VerificationURICompleteBytes >= 128 && p.VerificationURICompleteBytes <= 2048 && p.LookupLimit >= 1 && p.LookupLimit <= 100
}

// NewStore selects the unbound, OAuth-only recent-password-human device
// profile. It borrows the existing base adapter and performs no database IO.
func NewStore(base *postgres.Store, c Config) (*Store, error) {
	access := deviceaccess.Select()
	env, err := base.DeviceEnvironment(access)
	if err != nil || !validDevicePolicy(c.Policy, env.Issuer.String()) || len(c.LookupKeys) < 1 || len(c.LookupKeys) > 4 {
		return nil, oauth.ErrInvalidRequest
	}
	c.LookupKeys = slices.Clone(c.LookupKeys)
	d := &Store{config: c, env: env, storage: &storage{}}
	for i, key := range c.LookupKeys {
		if key.Version() == 0 {
			return nil, oauth.ErrInvalidRequest
		}
		if key.Version() == c.ActiveLookupKeyVersion {
			d.active = key
		}
		for _, old := range c.LookupKeys[:i] {
			if key.Version() == old.Version() {
				return nil, oauth.ErrInvalidRequest
			}
		}
	}
	if d.active.Version() == 0 {
		return nil, oauth.ErrInvalidRequest
	}
	d.core, err = base.BindDevice(access, c.Policy, c.LookupKeys, d.storage)
	if err != nil {
		return nil, err
	}
	pool, quotedSchema := d.core.DeviceSQL()
	d.storage.schema = quotedSchema
	backend, err := ratepg.New(pool, ratepg.Options{Timeout: env.MaximumDuration, LockTimeout: env.MaximumDuration, Clock: ratepg.ServerClock})
	if err != nil {
		return nil, oauth.ErrInvalidRequest
	}
	d.rates, err = rate.NewService(backend)
	if err != nil {
		return nil, oauth.ErrInvalidRequest
	}
	// Count every lookup, not only failures; a stable per-IP key contains no
	// guessed code and does not reveal success through the rate store.
	d.lookupPolicy, err = rate.NewPolicy(rate.PolicySpec{ID: "oauth-device-user-code", Revision: "1", Algorithm: rate.SlidingWindow, Capacity: uint64(c.Policy.LookupLimit), Period: time.Hour, MaxCost: 1, FailureMode: rate.FailClosed, Consistency: rate.ConsistencyStrong})
	if err != nil {
		return nil, oauth.ErrInvalidRequest
	}
	d.pollPolicy, err = rate.NewPolicy(rate.PolicySpec{ID: "oauth-device-poll-ip", Revision: "1", Algorithm: rate.SlidingWindow, Capacity: 120, Period: time.Hour, MaxCost: 1, FailureMode: rate.FailClosed, Consistency: rate.ConsistencyStrong})
	if err != nil {
		return nil, oauth.ErrInvalidRequest
	}
	return d, nil
}

// DevicePolicy returns a safe copy of the configured native policy.
func (d *Store) DevicePolicy() oauth.DevicePolicy {
	if d == nil {
		return oauth.DevicePolicy{}
	}
	return d.config.Policy
}
