package si09consumer_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/faustbrian/go-audit"
	"github.com/faustbrian/go-authorization/v3"
	"github.com/faustbrian/go-clock"
	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	oauthbase "github.com/faustbrian/go-identity/http/oauthserver/base"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/risk"
	riskpg "github.com/faustbrian/go-identity/risk/postgres"
	oauth "github.com/faustbrian/go-oauth-server"
	oauthpostgres "github.com/faustbrian/go-oauth-server/postgres"
	password "github.com/faustbrian/go-password/v2"
	database "github.com/faustbrian/go-postgres"
	ratepg "github.com/faustbrian/go-rate-limit/v2/postgres"
	"github.com/faustbrian/go-secret-envelope/v2/adapters/keyring"
)

const origin = "https://issuer.example"

// Only application input policy is supplied here. The public authorization
// engine decides, and the native PostgreSQL owners independently fence current
// tenant, service-account, counters, journal, grant, audit and outbox authority.
type workloadPolicy struct{}

func (workloadPolicy) Evaluate(ctx context.Context, r authorization.Request) (authorization.Decision, error) {
	decision := authorization.Decision{Outcome: authorization.Deny}
	if err := ctx.Err(); err != nil {
		return decision, err
	}
	_, commandErr := identity.ParseCommandID(string(r.Resource.ID))
	if string(r.Tenant) != tenant || r.Subject.Kind != authorization.SubjectServiceAccount || r.Subject.ID != "si09-worker" || r.Resource.Type != "identity.anonymous-flow" || commandErr != nil {
		return decision, nil
	}
	switch r.Action {
	case "identity.oauth-server.token", "identity.oauth-server.token.recover", "identity.oauth-server.revoke", "identity.oauth-server.revoke.recover":
		decision.Outcome = authorization.Allow
	}
	return decision, nil
}

func randomKey(t *testing.T) [32]byte {
	t.Helper()
	var key [32]byte
	if _, err := rand.Read(key[:]); err != nil {
		t.Fatal("test entropy unavailable")
	}
	return key
}

func nativeService(t *testing.T, pool *database.Pool) (*oauth.Service, string) {
	t.Helper()
	snapshot, err := authorization.NewSnapshot(9, authorization.DenyOverrides, authorization.PolicyDefinition{ID: "si09-workload", Revision: 9, Evaluator: workloadPolicy{}})
	if err != nil {
		t.Fatal(err)
	}
	engine, err := authorization.NewEngine(snapshot)
	if err != nil {
		t.Fatal(err)
	}
	decisions, err := authorization.NewDecisionService(engine)
	if err != nil {
		t.Fatal(err)
	}
	query := kernel.CommandQueryPolicy{Clock: clock.System{}, Authorization: decisions, PolicyVersion: 9}
	coordinator := kernel.CoordinatorConfig{MaximumDuration: 4 * time.Second, LeaseDuration: 5 * time.Second, CurrentFingerprintKeyVersion: 1, RetainedFingerprintKeys: map[uint32][32]byte{1: randomKey(t)}, QueryPolicy: &query, AdmissionPolicy: &query}
	requestKeys, err := kernel.NewRequestKeyConfig("si09-oauth", randomKey(t), query)
	if err != nil {
		t.Fatal(err)
	}
	policy, err := risk.NewPolicy(risk.PolicyConfig{
		Version: 9,
		Limits:  risk.VelocityLimits{MaxDimensions: 4, MaxCounters: 16, MaxWindow: time.Hour, MaxLimit: 120, KeyBytes: 64, RetryAfterMax: time.Hour},
		Profiles: []risk.Profile{
			{Class: risk.Authentication, Phase: risk.BeforeCredential, Dimensions: []risk.Dimension{risk.TenantDimension, risk.NetworkDimension, risk.DeviceDimension, risk.IdentifierDimension}, Window: 5 * time.Minute, Limit: 10, ThresholdAction: risk.Throttle, EvidenceTTL: 5 * time.Minute, Unknown: risk.DenyUnknown, MaxCounters: 4, RequiredSignals: []string{"velocity"}},
			{Class: risk.CredentialMutation, Phase: risk.ReserveWithCommand, Dimensions: []risk.Dimension{risk.TenantDimension, risk.SubjectDimension, risk.SessionDimension, risk.NetworkDimension}, Window: 15 * time.Minute, Limit: 5, ThresholdAction: risk.Deny, EvidenceTTL: 15 * time.Minute, Unknown: risk.DenyUnknown, MaxCounters: 4, RequiredSignals: []string{"velocity"}},
			{Class: risk.Privileged, Phase: risk.ReserveWithCommand, Dimensions: []risk.Dimension{risk.TenantDimension, risk.ActorDimension, risk.ResourceDimension, risk.NetworkDimension}, Window: time.Hour, Limit: 20, ThresholdAction: risk.Deny, EvidenceTTL: 15 * time.Minute, Unknown: risk.DenyUnknown, MaxCounters: 4, RequiredSignals: []string{"velocity"}},
			{Class: risk.StateNeutralRead, Phase: risk.BeforeReturn, Dimensions: []risk.Dimension{risk.TenantDimension, risk.SubjectOrNetworkDimension}, Window: time.Minute, Limit: 120, ThresholdAction: risk.Throttle, EvidenceTTL: time.Minute, Unknown: risk.StepUpWithIndependentFactor, MaxCounters: 2, RequiredSignals: []string{"velocity"}},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	bytes := func() []byte { key := randomKey(t); return append([]byte(nil), key[:]...) }
	digest, err := risk.NewCounterDigestKey(1, bytes())
	if err != nil {
		t.Fatal(err)
	}
	evidence, err := risk.NewEvidenceKey(1, bytes(), bytes())
	if err != nil {
		t.Fatal(err)
	}
	tokenKey, err := oauth.NewTokenDigestKey(1, bytes())
	if err != nil {
		t.Fatal(err)
	}
	envelopes, err := keyring.New(map[string][]byte{"oauth-envelope": bytes()})
	if err != nil {
		t.Fatal(err)
	}
	issuer, err := oauth.NewIssuer(origin)
	if err != nil {
		t.Fatal(err)
	}
	owner, err := oauth.NewPlatformOwner("deployment")
	if err != nil {
		t.Fatal(err)
	}
	scopes, err := oauth.NewScopeCatalog([]string{"workload:read", "workload:write"})
	if err != nil {
		t.Fatal(err)
	}
	workload, err := oauth.NewWorkload(tenant, "si09-worker", 30*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	client := oauth.Client{ID: "si09-machine", Owner: owner, Version: 1, AuthenticationMethod: "client_secret_basic", Resource: "https://resource.example", Scopes: scopes.Scopes(), Workload: workload}
	token, err := oauth.NewToken()
	if err != nil {
		t.Fatal(err)
	}
	secretWire, err := token.Reveal()
	if err != nil {
		t.Fatal(err)
	}
	secret, err := password.NewSecret([]byte(secretWire))
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := oauth.NewClientSecretVerifier(client.ID, client.Version, secret)
	secret.Destroy()
	if err != nil {
		t.Fatal(err)
	}
	protocol := oauth.Config{AccessFormat: oauth.AccessFormatOpaque, Issuer: issuer, Environment: "si09-consumer", Resource: client.Resource, Scopes: scopes, Clients: []oauth.Client{client}, ClientSecrets: []oauth.ClientSecretVerifier{verifier}, OwningClientIntrospection: true, Clock: clock.System{}, MaximumDuration: 4 * time.Second, CodeTTL: time.Minute, ContinuationTTL: time.Minute, AccessTTL: time.Minute, RefreshTTL: time.Hour}
	protocol.Discovery = oauth.DiscoveryConfig{Enabled: true, TokenEndpoint: origin + "/oauth2/token", RevocationEndpoint: origin + "/oauth2/revoke", IntrospectionEndpoint: origin + "/oauth2/introspect"}
	config := oauthpostgres.Config{AccessSubjectKey: [32]byte{0x5a, 0x17}, AccessSubjectSource: oauthpostgres.AccessSubjectKeyed,
		Schema: "oauth_store", Protocol: protocol,
		WorkloadAuthority: oauthpostgres.WorkloadAuthorityConfig{GlobalAuthorityID: "deployment", PolicyNamespace: "oauth-workloads"},
		TokenKeys:         []oauth.TokenDigestKey{tokenKey}, ActiveTokenKeyVersion: 1, IntentKey: randomKey(t), ActiveEnvelopeKeyID: "oauth-envelope",
		Coordinator: coordinator, RequestKeys: requestKeys, PolicyID: "si09-native",
		Counters: riskpg.Config{Schema: "risk_store", PolicyVersion: 9, EvidenceKeys: []risk.EvidenceKey{evidence}, EnvelopeKeys: map[string][]byte{"counter": bytes()}, CurrentEnvelopeKey: "counter", CommandCounters: &risk.CommandCounterPolicyConfig{Policy: policy, Keys: []risk.CounterDigestKey{digest}}, EnforceLockouts: true},
	}
	service, err := oauthpostgres.NewService(pool, config, envelopes)
	if err != nil {
		t.Fatal("ordinary native workload constructor required optional composition", err)
	}
	return service, secretWire
}

func TestSelectedBaseHTTPAndNativePostgresConsumer(t *testing.T) {
	ctx, pool, db := isolatedPostgres(t)
	installSelectedOwners(t, ctx, pool, db)
	service, secret := nativeService(t, pool)
	discovery, err := service.DiscoveryOauth(ctx, oauth.DiscoveryOauthRequest{})
	if err != nil || discovery.Metadata.Issuer != origin || discovery.Metadata.AuthorizationEndpoint != "" || len(discovery.Metadata.GrantTypesSupported) != 1 || discovery.Metadata.GrantTypesSupported[0] != "client_credentials" || len(discovery.Metadata.ResponseTypesSupported) != 0 {
		t.Fatal("native metadata advertised an unselected grant", err)
	}
	rate, err := ratepg.OpenStrict(ctx, pool.Raw(), ratepg.StrictOptions{Options: ratepg.Options{Timeout: time.Second, LockTimeout: time.Second, Clock: ratepg.ServerClock}, RollbackTimeout: time.Second})
	if err != nil {
		t.Fatal("real PostgreSQL HTTP admission unavailable", err)
	}
	network := identityhttp.NetworkConfig{
		Limits:               identityhttp.Limits{MaximumHeaderBytes: 4096, MaximumURLBytes: 2048, MaximumBodyBytes: 4096, MaximumDecodedBytes: 4096, MaximumFields: 32, MaximumDepth: 4},
		MaximumForwardedHops: 1, PublicHosts: []string{"issuer.example"},
	}
	feature, err := oauthbase.NewFeature(ctx, oauthbase.FeatureConfig{Service: service, Token: true, Introspect: true, Revoke: true, Network: network, Rate: oauthbase.RateConfig{Shared: rate, Namespace: "si09-http", Now: time.Now, MaximumDuration: time.Second}, Now: time.Now, MaximumDuration: 4 * time.Second})
	if err != nil {
		t.Fatal("selected OAuth HTTP composition failed", err)
	}
	var server *identityhttp.HTTPServer
	probe, err := identityhttp.NewProbeFeature(identityhttp.ProbeConfig{State: func() identityhttp.ServerState {
		if server == nil {
			return identityhttp.ServerNew
		}
		return server.State()
	}, Timeout: time.Second, Readiness: identityhttp.ReadinessProvider{Check: func(ctx context.Context) (identityhttp.ReadinessSnapshot, error) {
		err := pool.Raw().Ping(ctx)
		return identityhttp.ReadinessSnapshot{Ready: err == nil}, err
	}}})
	if err != nil {
		t.Fatal(err)
	}
	operations, err := identityhttp.NewOperationDescriptors(identityhttp.FeatureServices{Features: []identityhttp.Feature{feature, probe}})
	if err != nil {
		t.Fatal(err)
	}
	handler, document, err := identityhttp.NewRouter(identityhttp.TransportPolicy{HandlerTimeout: 4 * time.Second, Document: identityhttp.DocumentConfig{Title: "SI-09 selected consumer", Version: "1"}, Network: network}, operations, nil)
	if err != nil {
		t.Fatal(err)
	}
	var metadata struct {
		Paths map[string]map[string]json.RawMessage `json:"paths"`
	}
	if err := json.Unmarshal(document.JSON(), &metadata); err != nil || len(metadata.Paths) != 5 {
		t.Fatal("selected metadata contains missing or unselected routes")
	}
	for path, method := range map[string]string{"/oauth2/token": "post", "/oauth2/introspect": "post", "/oauth2/revoke": "post", "/healthz": "get", "/readyz": "get"} {
		if len(metadata.Paths[path]) != 1 || metadata.Paths[path][method] == nil {
			t.Fatal("selected operation missing from HTTP metadata", path)
		}
	}
	server, err = identityhttp.NewHTTPServer(identityhttp.ServerConfig{Address: "127.0.0.1:0", ReadHeaderTimeout: time.Second, ReadTimeout: 5 * time.Second, WriteTimeout: 5 * time.Second, IdleTimeout: time.Second, HandlerTimeout: 4 * time.Second, ShutdownDrain: time.Second, MaximumHeaderBytes: 4096}, handler)
	if err != nil {
		t.Fatal(err)
	}
	client, listener := tlsLoopback(t)
	done := make(chan error, 1)
	go func() { done <- server.Serve(ctx, listener) }()
	t.Cleanup(func() {
		bounded, stop := context.WithTimeout(context.Background(), 3*time.Second)
		defer stop()
		if err := server.Shutdown(bounded); err != nil {
			t.Error("HTTP shutdown failed", err)
		}
		select {
		case err := <-done:
			if err != nil {
				t.Error("HTTP serve failed", err)
			}
		case <-bounded.Done():
			t.Error("HTTP server did not drain")
		}
	})
	select {
	case <-server.Started():
	case <-ctx.Done():
		t.Fatal("HTTP server did not start")
	}
	request := func(method, path string, form url.Values, credential string, status int, target any) {
		t.Helper()
		req, err := http.NewRequestWithContext(ctx, method, origin+path, strings.NewReader(form.Encode()))
		if err != nil {
			t.Fatal(err)
		}
		if form != nil {
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		}
		if credential != "" {
			req.SetBasicAuth("si09-machine", credential)
		}
		response, err := client.Do(req)
		if err != nil {
			t.Fatal("HTTPS consumer request failed", path, err)
		}
		defer response.Body.Close()
		wire, err := io.ReadAll(io.LimitReader(response.Body, 16385))
		if err != nil || len(wire) > 16384 || response.StatusCode != status || response.Header.Get("Cache-Control") != "no-store" {
			t.Fatal("HTTP status/bounds/cache contract failed", path, response.StatusCode)
		}
		if target != nil && json.Unmarshal(wire, target) != nil {
			t.Fatal("invalid HTTP JSON", path)
		}
	}
	request("GET", "/readyz", nil, "", http.StatusOK, nil)
	for _, path := range []string{"/oauth2/device_authorization", "/oauth2/authorize", "/.well-known/oauth-authorization-server", "/v1/password/sign-in", "/v1/scim/Users"} {
		request("POST", path, nil, "", http.StatusNotFound, nil)
	}
	grant := url.Values{"grant_type": {"client_credentials"}, "scope": {"workload:read"}, "resource": {"https://resource.example"}}
	for _, credential := range []string{"", strings.Repeat("A", 43)} {
		var denied struct {
			Error string `json:"error"`
		}
		request("POST", "/oauth2/token", grant, credential, http.StatusUnauthorized, &denied)
		if denied.Error != "invalid_client" {
			t.Fatal("missing or incorrect Basic credentials did not fail closed")
		}
	}
	var issued struct {
		AccessToken  string `json:"access_token"`
		TokenType    string `json:"token_type"`
		RefreshToken string `json:"refresh_token"`
		Scope        string `json:"scope"`
		ExpiresIn    int    `json:"expires_in"`
	}
	request("POST", "/oauth2/token", grant, secret, http.StatusOK, &issued)
	if len(issued.AccessToken) != 43 || issued.TokenType != "Bearer" || issued.RefreshToken != "" || issued.Scope != "workload:read" || issued.ExpiresIn <= 0 || issued.ExpiresIn > 30 {
		t.Fatal("Basic client_credentials did not return the exact workload grant")
	}
	var active struct {
		Active   bool   `json:"active"`
		Subject  string `json:"sub"`
		ClientID string `json:"client_id"`
		Scope    string `json:"scope"`
	}
	request("POST", "/oauth2/introspect", url.Values{"token": {issued.AccessToken}}, secret, http.StatusOK, &active)
	if !active.Active || active.Subject != "si09-worker" || active.ClientID != "si09-machine" || active.Scope != "workload:read" {
		t.Fatal("native HTTP introspection lost workload authority")
	}
	request("POST", "/oauth2/revoke", url.Values{"token": {issued.AccessToken}}, secret, http.StatusOK, nil)
	active.Active = true
	request("POST", "/oauth2/introspect", url.Values{"token": {issued.AccessToken}}, secret, http.StatusOK, &active)
	if active.Active {
		t.Fatal("native HTTP revocation left access active")
	}
	var users, consents, roots, audits, created, revoked, effects int
	if err := pool.Raw().QueryRow(ctx, `SELECT
 (SELECT count(*) FROM identity.users),
 (SELECT count(*) FROM oauth_store.consents),
 (SELECT count(*) FROM oauth_store.artifacts WHERE kind=3 AND parent_artifact_id IS NULL AND workload_only),
 (SELECT count(*) FROM audit.records WHERE action LIKE 'identity.oauth_server.%' AND outcome=1 AND actor_kind=$1 AND actor_id='si09-worker'),
 (SELECT count(*) FROM public.outbox_messages WHERE topic='grant.created.v1'),
 (SELECT count(*) FROM public.outbox_messages WHERE topic='oauth_access.revoked.v1'),
 (SELECT count(*) FROM oauth_store.effects)`, int16(audit.ActorService)).Scan(&users, &consents, &roots, &audits, &created, &revoked, &effects); err != nil || users != 0 || consents != 0 || roots != 1 || audits != 2 || created != 1 || revoked != 1 || effects != 2 {
		t.Fatal("real workload did not preserve original durable effects", err)
	}
	var absent bool
	if err := pool.Raw().QueryRow(ctx, `SELECT to_regclass('oauth_store.devices') IS NULL AND to_regclass('oauth_store.device_effects') IS NULL AND to_regnamespace('password_store') IS NULL AND to_regnamespace('session_store') IS NULL`).Scan(&absent); err != nil || !absent {
		t.Fatal("base consumer installed unselected implementation history", err)
	}
	if err := server.Shutdown(ctx); err != nil {
		t.Fatal("explicit HTTP drain failed", err)
	}
	if server.State() != identityhttp.ServerStopped {
		t.Fatal("HTTP shutdown did not reach the terminal stopped state")
	}
	// A server-side request has an origin-form RequestURI, not the absolute
	// client URL. Preserve the same configured HTTPS authority after drain.
	probeRequest := httptest.NewRequest("GET", "/readyz", nil)
	probeRequest.Host = "issuer.example"
	probeRequest.RemoteAddr = "127.0.0.1:1234"
	probeRequest.TLS = &tls.ConnectionState{}
	probeResponse := httptest.NewRecorder()
	handler.ServeHTTP(probeResponse, probeRequest)
	if probeResponse.Code != http.StatusServiceUnavailable || probeResponse.Body.String() != "{\"ready\":false}\n" || probeResponse.Header().Get("Cache-Control") != "no-store" {
		t.Fatal("post-drain probe did not return its exact not-ready response", probeResponse.Code)
	}
}

// Requests retain the configured HTTPS issuer and certificate validation; only
// the client's dial target is the disposable local listener, never public DNS.
func tlsLoopback(t *testing.T) (*http.Client, net.Listener) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	certificate := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "issuer.example"}, DNSNames: []string{"issuer.example"}, NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, BasicConstraintsValid: true}
	der, err := x509.CreateCertificate(rand.Reader, certificate, certificate, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	roots := x509.NewCertPool()
	roots.AddCert(leaf)
	transport := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}, DialContext: func(ctx context.Context, _, address string) (net.Conn, error) {
		if address != "issuer.example:443" {
			return nil, identityhttp.ErrInvalidInput
		}
		return (&net.Dialer{Timeout: time.Second}).DialContext(ctx, "tcp4", listener.Addr().String())
	}}
	client := &http.Client{Transport: transport, Timeout: 6 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	t.Cleanup(client.CloseIdleConnections)
	return client, tls.NewListener(listener, &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}, MinVersion: tls.VersionTLS12})
}
