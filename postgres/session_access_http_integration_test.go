//go:build integration && oauthflow

package oauthpostgres_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"testing"
	"time"

	"github.com/faustbrian/go-clock"
	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	oauthserverbase "github.com/faustbrian/go-identity/http/oauthserver/base"
	oauth "github.com/faustbrian/go-oauth-server"
	oauthpostgres "github.com/faustbrian/go-oauth-server/postgres"
	ratepg "github.com/faustbrian/go-rate-limit/v2/postgres"
)

// Reuse the genuine Reference HTTPS registration/signin and managed consent
// fixture. Only the opt-in route is mounted here; no credential, session,
// capability, signing, journal or atomic admission owner is replaced.
func TestNativeSessionAccessHTTPCommitsJWTOnceAndRetriesOnlyMetadata(t *testing.T) {
	const path = "/v1/oauth-server/session-token"
	const requestKey = "private-session-token-http-original"
	const lifetime = 30 * time.Second
	f := passwordFixture(t)
	f.oauth.ConsentManagement = true
	configurePrivateProofFixturePolicy(t, &f)
	base := oauthpostgres.MigrationSource{Schema: "oauth_store", Version: 7000}
	consent := oauthpostgres.ConsentMigrationSource{Base: base, Schema: "oauth_store", Version: 7002}
	signing := oauthpostgres.SigningMigrationSource{Base: consent, Schema: "oauth_store", Version: 7003}
	private := oauthpostgres.SessionAccessMigrationSource{Base: signing, Schema: "oauth_store", Version: 7004}
	core, _, _, store, key := oidcFixtureWithLifecycle(t, &f, clock.System{}, nil, private)
	proofs, issuer, prepare := privateProofServiceFixture(t, f, store)
	consentedCode(t, f, core)
	prepared, err := proofs.Prepare(f.ctx, prepare)
	if err != nil || prepared.Completion.Outcome != identity.CommitOutcomeCommitted || prepared.Completion.Replayed || prepared.GrantID == "" {
		t.Fatal("current native browser and managed consent did not prepare a proof", err)
	}
	grant, proofOrigin, _, err := issuer.ValidateIssuedProof(f.ctx, f.pool, prepared.Proof, "identity.oauth-server.session-token")
	if err != nil || proofOrigin != prepared.Completion.CommandID || grant.Payload().Resource != prepared.GrantID || grant.Payload().MaxUses != 1 {
		t.Fatal("HTTP fixture lacks genuine committed one-use proof provenance", err)
	}

	authority, err := oauth.NewSigningAuthority(f.oauth.Protocol.Clock, f.oauth.Protocol.AccessTTL)
	if err != nil {
		t.Fatal(err)
	}
	restored, err := oauth.NewSigningService(authority, store)
	if err != nil {
		t.Fatal(err)
	}
	if err := restored.Install(f.ctx, "initial", key); err != nil {
		t.Fatal("restore the existing private signing key", err)
	}
	if err := restored.Activate(f.ctx, "initial"); err != nil {
		t.Fatal("reuse the already published signing selection", err)
	}
	var subjectKey, digestKey, rateKey [32]byte
	for _, material := range []*[32]byte{&subjectKey, &digestKey, &rateKey} {
		if _, err := rand.Read(material[:]); err != nil {
			t.Fatal(err)
		}
	}
	owner, err := oauthpostgres.NewSessionAccessService(proofs, oauthpostgres.SessionAccessConfig{
		Signing: authority, Lifetime: lifetime, SubjectKey: subjectKey,
		CurrentDigestVersion: 1, DigestKeys: map[uint32][32]byte{1: digestKey},
	})
	if err != nil {
		t.Fatal("compose native session JWT owner", err)
	}

	// Reference installed the native ordinary rate schema. Select its optional
	// atomic history too, exactly as other native keyed HTTP fixtures do.
	var atomicSchema bool
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT to_regclass('public.rate_limit_atomic_commands') IS NOT NULL`).Scan(&atomicSchema); err != nil {
		t.Fatal(err)
	}
	if !atomicSchema {
		if _, err := f.pool.Raw().Exec(f.ctx, ratepg.AtomicSchemaMigration().Up); err != nil {
			t.Fatal("install native atomic rate history", err)
		}
	}
	backend, err := ratepg.NewStrict(f.pool.Raw(), ratepg.StrictOptions{
		Options:         ratepg.Options{Timeout: time.Second, LockTimeout: 500 * time.Millisecond, Clock: ratepg.ServerClock},
		RollbackTimeout: time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	rate, err := identityhttp.NewKeyedSecretRateLimiter(identityhttp.KeyedSecretRateConfig{
		Shared: backend, Namespace: "native-session-token-http", Key: rateKey,
		Now: f.oauth.Protocol.Clock.Now, MaximumDuration: time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := rate.Close(); err != nil {
			t.Error("close native HTTP admission owner", err)
		}
	})
	origin, err := url.Parse(f.oauth.Protocol.Issuer.String())
	if err != nil {
		t.Fatal(err)
	}
	network := identityhttp.NetworkConfig{
		Limits: identityhttp.Limits{MaximumHeaderBytes: 32768, MaximumURLBytes: 4096, MaximumBodyBytes: 32768,
			MaximumDecodedBytes: 32768, MaximumFields: 64, MaximumDepth: 8},
		MaximumForwardedHops: 1,
		TenantHosts:          []identityhttp.TenantHost{{Host: origin.Hostname(), TenantID: f.tenant}},
	}
	feature, err := oauthserverbase.NewSessionTokenFeature(f.ctx, oauthserverbase.SessionTokenFeatureConfig{
		Sessions: f.sessions, Rate: rate, Network: network, SessionCookie: f.phoneInput.signin.Issuance.Cookie,
		Origin: identityhttp.Origin(origin.String()), Now: f.oauth.Protocol.Clock.Now, MaximumDuration: 5 * time.Second,
		Exchange: func(ctx context.Context, input oauthserverbase.SessionTokenHTTPInput) (oauthserverbase.SessionTokenHTTPResult, error) {
			result, err := owner.SessionToken(ctx, oauthpostgres.SessionTokenRequest{
				SessionAccessProofRequest: oauthpostgres.SessionAccessProofRequest{
					TenantID: input.TenantID, Session: input.Bearer, CSRF: input.CSRF,
					Origin: string(input.Origin), Network: input.ClientIP.String(), RequestKey: input.IdempotencyKey,
				},
				Proof: input.Proof, ProofCommandID: input.ProofCommandID, GrantID: input.GrantID,
			})
			return oauthserverbase.SessionTokenHTTPResult{AccessToken: result.AccessToken, ExpiresAt: result.ExpiresAt,
				Scopes: result.Scopes, Completion: result.Completion}, err
		},
	})
	if err != nil {
		t.Fatal("select native private session-token feature", err)
	}
	operations, err := identityhttp.NewOperationDescriptors(identityhttp.FeatureServices{Features: []identityhttp.Feature{feature}})
	if err != nil {
		t.Fatal(err)
	}
	policy := identityhttp.TransportPolicy{Network: network, HandlerTimeout: 5 * time.Second,
		Document: identityhttp.DocumentConfig{Title: "Native private session-token acceptance", Version: "1"}}
	handler, document, err := identityhttp.NewRouter(policy, operations, nil)
	if err != nil {
		t.Fatal("compose selected route and actual OpenAPI", err)
	}
	assertNativeSessionTokenHTTPDocument(t, document, true)
	disabledHandler, disabledDocument, err := identityhttp.NewRouter(policy, nil, nil)
	if err != nil {
		t.Fatal("compose disabled route selection", err)
	}
	assertNativeSessionTokenHTTPDocument(t, disabledDocument, false)
	selected := nativeSessionTokenTLSServer(t, handler)
	disabled := nativeSessionTokenTLSServer(t, disabledHandler)

	csrf, err := f.csrf.Reveal()
	if err != nil {
		t.Fatal(err)
	}
	var body []byte
	err = prepared.Proof.Transfer(f.ctx, func(_ context.Context, proof []byte) error {
		var err error
		body, err = json.Marshal(map[string]string{"proof": string(proof), "proof_command_id": string(prepared.Completion.CommandID), "grant_id": prepared.GrantID})
		return err
	})
	if err != nil {
		t.Fatal("encode the originally issued proof for HTTPS", err)
	}
	defer clear(body)
	cookie, err := f.phoneInput.signin.Issuance.Cookie.DeletionAttributes()
	if err != nil {
		t.Fatal(err)
	}
	invoke := func(server *httptest.Server, modify func(*http.Request)) (int, []byte) {
		t.Helper()
		request, err := http.NewRequestWithContext(f.ctx, http.MethodPost, server.URL+path, bytes.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		// passwordFixture owns a live TLS listener but deliberately exposes no
		// remount hook. Retain its exact browser authority on this second local
		// TLS listener; only the connection destination differs, not Host/Origin.
		request.Host = origin.Host
		request.Header.Set("Origin", origin.String())
		request.Header.Set("Content-Type", "application/json")
		request.Header.Set("Idempotency-Key", requestKey)
		request.Header.Set("X-CSRF-Token", csrf)
		request.AddCookie(&http.Cookie{Name: cookie.Name, Value: f.browser.Token()})
		if modify != nil {
			modify(request)
		}
		response, err := server.Client().Do(request)
		if err != nil {
			t.Fatal("local native HTTPS exchange unavailable", err)
		}
		payload, readErr := io.ReadAll(io.LimitReader(response.Body, 32769))
		closeErr := response.Body.Close()
		if readErr != nil || closeErr != nil || len(payload) > 32768 || response.TLS == nil {
			t.Fatal("local HTTPS response boundary failed")
		}
		if response.Header.Get("Cache-Control") != "no-store" || response.Header.Get("X-Content-Type-Options") != "nosniff" ||
			len(response.Header.Values("Set-Cookie")) != 0 || response.Header.Get("X-CSRF-Token") != "" {
			t.Fatal("private HTTPS response lost no-store or disclosed browser custody")
		}
		return response.StatusCode, payload
	}
	before := readSessionAccessExchangeState(t, f, prepared.GrantID, prepared.Completion.CommandID)
	if before.issuances != 0 || before.privateGrants != 0 || before.proofs != 1 || before.proofUses != 0 {
		t.Fatal("proof preparation already spent proof or issued a private grant")
	}
	initialDebits := nativeSessionTokenRateCommands(t, f)
	if status, payload := invoke(disabled, nil); status != http.StatusNotFound {
		clear(payload)
		t.Fatal("unselected private operation was reachable", status)
	} else {
		clear(payload)
	}
	for _, denied := range []struct {
		name   string
		modify func(*http.Request)
	}{
		{"different exact origin", func(r *http.Request) { r.Header.Set("Origin", "https://different.example.invalid") }},
		{"missing synchronizer header", func(r *http.Request) { r.Header.Del("X-CSRF-Token") }},
	} {
		t.Run(denied.name, func(t *testing.T) {
			status, payload := invoke(selected, denied.modify)
			defer clear(payload)
			if status != http.StatusForbidden {
				t.Fatal("invalid browser origin/header did not deny exchange", status)
			}
			if state := readSessionAccessExchangeState(t, f, prepared.GrantID, prepared.Completion.CommandID); state != before {
				t.Fatal("HTTP denial changed native proof or issuance state")
			}
			if nativeSessionTokenRateCommands(t, f) != initialDebits {
				t.Fatal("invalid HTTP browser envelope reached native rate admission")
			}
		})
	}
	var invalidCSRF [32]byte
	if _, err := rand.Read(invalidCSRF[:]); err != nil {
		t.Fatal(err)
	}
	status, payload := invoke(selected, func(r *http.Request) {
		r.Header.Set("X-CSRF-Token", base64.RawURLEncoding.EncodeToString(invalidCSRF[:]))
	})
	clear(invalidCSRF[:])
	clear(payload)
	if status != http.StatusForbidden {
		t.Fatal("native exchange accepted a well-formed but unbound synchronizer", status)
	}
	if state := readSessionAccessExchangeState(t, f, prepared.GrantID, prepared.Completion.CommandID); state != before {
		t.Fatal("native synchronizer denial consumed proof or issued a grant")
	}
	if nativeSessionTokenRateCommands(t, f) != initialDebits+1 {
		t.Fatal("genuine browser request did not use the strict native atomic rate owner")
	}

	started := f.oauth.Protocol.Clock.Now()
	status, payload = invoke(selected, nil)
	defer clear(payload)
	var first nativeSessionTokenHTTPResponse
	if status != http.StatusOK || json.Unmarshal(payload, &first) != nil || first.Error != "" || first.Completion.Outcome != "committed" ||
		first.Completion.CommandID == "" || first.Completion.Replayed || first.AccessToken == "" || first.TokenType != "Bearer" ||
		!slices.Equal(first.Scopes, []string{"identity:read"}) || !first.ExpiresAt.After(started) || first.ExpiresAt.After(f.oauth.Protocol.Clock.Now().Add(lifetime)) {
		t.Fatal("first acknowledged native HTTPS exchange did not deliver the committed JWT", status)
	}
	claims := readSessionAccessJWTClaims(t, first.AccessToken, key)
	if claims.GrantID != prepared.GrantID || claims.Issuer != origin.String() || claims.Audience != f.oauth.Protocol.Resource ||
		claims.Environment != f.oauth.Protocol.Environment || claims.TenantID != string(f.tenant) || claims.ClientID != "public-web" ||
		claims.Purpose != "session_access" || claims.OwnerID == "" || claims.Subject == "" || claims.Subject == claims.OwnerID ||
		claims.Root.SessionID == "" || claims.Root.FamilyID == "" || claims.Parent != claims.Root ||
		claims.ExpiresAt != first.ExpiresAt.Unix() || !slices.Equal(claims.Scopes, first.Scopes) {
		t.Fatal("HTTP mapping changed the fixed native JWT profile or source provenance")
	}
	after := readSessionAccessExchangeState(t, f, prepared.GrantID, prepared.Completion.CommandID)
	if after.grants != before.grants+1 || after.privateGrants != 1 || after.issuances != 1 || after.proofUses != 1 ||
		after.proofs != 1 || after.exchangeAudits != before.exchangeAudits+1 || after.artifacts != before.artifacts ||
		after.activeKid != "initial" || after.issuanceKid != "initial" || !after.grantExpiry.Equal(first.ExpiresAt) {
		t.Fatal("HTTPS exchange did not commit one grant/issuance/proof use/audit without opaque artifacts")
	}
	scopes, err := oauth.NewScopeCatalog([]string{"identity:read"})
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := oauthpostgres.NewSessionAccessResourceVerifier(owner, oauth.ResourceVerificationConfig{
		Issuer: f.oauth.Protocol.Issuer, Environment: f.oauth.Protocol.Environment, TenantID: f.tenant,
		ClientID: "public-web", ClientVersion: 1, Resource: f.oauth.Protocol.Resource, Scopes: scopes, MaximumDuration: 4 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	principal, err := verifier.Verify(f.ctx, oauth.ResourceVerifyRequest{AccessToken: first.AccessToken, Scope: "identity:read"})
	if err != nil || principal.TenantID() != f.tenant || string(principal.Subject()) != claims.OwnerID || principal.RequireScope("identity:read") != nil {
		t.Fatal("JWT delivered over HTTPS did not verify against genuine current native authority", err)
	}
	status, replayPayload := invoke(selected, nil)
	defer clear(replayPayload)
	var replay nativeSessionTokenHTTPResponse
	var replayFields map[string]json.RawMessage
	if status != http.StatusOK || json.Unmarshal(replayPayload, &replay) != nil || json.Unmarshal(replayPayload, &replayFields) != nil ||
		len(replayFields) != 1 || replayFields["completion"] == nil || replay.Completion.Outcome != "committed" ||
		!replay.Completion.Replayed || replay.Completion.CommandID != first.Completion.CommandID {
		t.Fatal("same original proof bytes and request key did not return completion alone", status)
	}
	if state := readSessionAccessExchangeState(t, f, prepared.GrantID, prepared.Completion.CommandID); state != after {
		t.Fatal("metadata-only HTTPS retry changed native issuance or proof state")
	}
	if nativeSessionTokenRateCommands(t, f) != initialDebits+1 {
		t.Fatal("same-key HTTPS retry created another native atomic rate debit")
	}
}

type nativeSessionTokenHTTPResponse struct {
	Completion struct {
		Outcome   string             `json:"outcome"`
		CommandID identity.CommandID `json:"command_id"`
		Replayed  bool               `json:"replayed"`
	} `json:"completion"`
	AccessToken string    `json:"access_token"`
	TokenType   string    `json:"token_type"`
	ExpiresAt   time.Time `json:"expires_at"`
	Scopes      []string  `json:"scopes"`
	Error       string    `json:"error"`
}

func nativeSessionTokenTLSServer(t *testing.T, handler http.Handler) *httptest.Server {
	t.Helper()
	server := httptest.NewUnstartedServer(handler)
	server.Config.ReadHeaderTimeout = time.Second
	server.Config.ReadTimeout = 5 * time.Second
	server.Config.WriteTimeout = 6 * time.Second
	server.Config.IdleTimeout = time.Second
	server.Config.MaxHeaderBytes = 32768
	server.StartTLS()
	server.Client().Timeout = 6 * time.Second
	t.Cleanup(server.Close)
	return server
}

func nativeSessionTokenRateCommands(t *testing.T, f authenticatedPasswordFixture) int {
	t.Helper()
	var commands int
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT count(*) FROM public.rate_limit_atomic_commands`).Scan(&commands); err != nil {
		t.Fatal("read native atomic rate debit history", err)
	}
	return commands
}

func assertNativeSessionTokenHTTPDocument(t *testing.T, document identityhttp.OpenAPIDocument, selected bool) {
	t.Helper()
	var wire struct {
		Paths map[string]map[string]struct {
			OperationID string `json:"operationId"`
		} `json:"paths"`
	}
	if json.Unmarshal(document.JSON(), &wire) != nil || document.Version() != "3.1.1" {
		t.Fatal("actual selected OpenAPI document is invalid")
	}
	methods, exists := wire.Paths["/v1/oauth-server/session-token"]
	if exists != selected || selected && (len(methods) != 1 || methods["post"].OperationID != "identity.oauth-server.session-token") {
		t.Fatal("actual OpenAPI disagrees with private operation selection")
	}
}
