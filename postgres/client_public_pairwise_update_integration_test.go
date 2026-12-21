//go:build integration && oauthflow

package oauthpostgres_test

import (
	"bytes"
	"errors"
	"slices"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
	migrations "github.com/faustbrian/go-migrations/v3"
	migrationdb "github.com/faustbrian/go-migrations/v3/postgres"
	oauth "github.com/faustbrian/go-oauth-server"
	oauthpostgres "github.com/faustbrian/go-oauth-server/postgres"
	"github.com/jackc/pgx/v5/stdlib"
)

func publicPairwiseMutationFixture(t *testing.T, faults ...*oauthCommitFault) retainedMutationFixture {
	t.Helper()
	f := passwordFixture(t, faults...)
	signer, defaultKey := managedPublicPairwiseFixture(t, &f, true)
	policy := f.oauth.Protocol.ManagedClients
	policy.Redirects = []string{"https://managed.example/callback", "https://managed.example/new", "https://foreign.example/new"}
	policy.PostLogoutRedirects = []string{"https://managed.example/logout", "https://managed.example/signed-out"}
	registration, _ := oauth.NewOIDCSubjectRegistration("pairwise", "managed.example", "subjects", 1)
	policy.PublicPairwiseRegistrations = []oauth.OIDCSubjectRegistration{registration}

	// Append update history after the installed rotation/public/signing/pairwise
	// prefix, retaining every original migration's identity and bytes.
	var source migrations.Source = oauthpostgres.ConsentMigrationSource{Base: oauthpostgres.MigrationSource{Schema: "oauth_store", Version: 7000}, Schema: "oauth_store", Version: 7002}
	source = oauthpostgres.ClientMigrationSource{Base: source, Schema: "oauth_store", Version: 7003}
	source = oauthpostgres.ClientRotationMigrationSource{Base: source, Schema: "oauth_store", Version: 7004}
	source = oauthpostgres.ClientPublicMigrationSource{Base: source, Schema: "oauth_store", Version: 7005}
	source = oauthpostgres.SigningMigrationSource{Base: source, Schema: "oauth_store", Version: 7006}
	source = oauthpostgres.PairwiseMigrationSource{Base: source, Schema: "oauth_store", Version: 7007}
	source = oauthpostgres.ClientUpdateMigrationSource{Base: source, Schema: "oauth_store", Version: 7008}
	db := stdlib.OpenDB(*f.pool.Raw().Config().ConnConfig)
	defer db.Close()
	backend, err := migrationdb.New(db)
	if err != nil {
		t.Fatal(err)
	}
	backend, err = backend.ForNamespace("oauth_server")
	if err != nil {
		t.Fatal(err)
	}
	runner, err := migrations.NewRunner(source, backend)
	if err != nil {
		t.Fatal(err)
	}
	if result, err := runner.Up(f.ctx); err != nil || len(result.Records()) != 1 {
		t.Fatal("public pairwise update did not append to installed native history", err)
	}
	if result, err := runner.Up(f.ctx); err != nil || len(result.Records()) != 0 {
		t.Fatal("public pairwise update replay changed installed history", err)
	}
	f.oauth.ClientMetadataUpdates = true
	policy.PublicOIDCUpdates, policy.PublicPairwiseUpdates = true, true
	subjectPolicy := randomPairwisePolicy(t, f, 1)
	core, child, store := managedPairwiseServices(t, f, signer, defaultKey, subjectPolicy)
	key, err := subjectPolicy.KeyRegistration(1)
	if err != nil || store.InstallSubjectKey(f.ctx, key) != nil || store.ActivateSubjectKey(f.ctx, "subjects", 1, 1) != nil {
		t.Fatal("public pairwise update fixture lost original subject-key custody", err)
	}
	request := clientCreateRequest(t, f, "public-pairwise-update-create")
	request.Public, request.Scopes, request.SubjectRegistration = true, []string{"openid"}, &registration
	request.PostLogoutRedirects = []string{"https://managed.example/logout"}
	created, err := core.ClientCreate(f.ctx, request)
	if err != nil || !created.Client.Public || created.Client.AuthenticationMethod != "none" || created.Secret != (oauth.Token{}) {
		t.Fatal("actual public pairwise update fixture changed public no-secret class", err)
	}
	return retainedMutationFixture{f, core, child, store, created.Client}
}

func TestNativePublicPairwiseClientUpdateIndependentConsumer(t *testing.T) {
	x := publicPairwiseMutationFixture(t)
	token, verified := consumeManagedPublicPairwise(t, x.f, x.core, x.child, x.client, "before-public-pairwise-update")
	code, proof := retainedOIDCUpdateCode(t, x.f, x.core, x.client, "public-pairwise-old-code")
	consentID := retainedOriginalConsent(t, x.f, x.core)
	var bindingsBefore int
	if err := x.f.pool.Raw().QueryRow(x.f.ctx, `SELECT count(*) FROM oauth_store.subject_bindings`).Scan(&bindingsBefore); err != nil {
		t.Fatal(err)
	}
	request := retainedOIDCReplacement(t, x.f, x.client, "public-pairwise-original-update")
	updated, err := x.core.ClientUpdate(x.f.ctx, request)
	if err != nil || updated.Completion.Outcome != identity.CommitOutcomeCommitted || updated.Completion.Replayed || updated.Client.Version != 2 || !updated.Client.Public || updated.Client.AuthenticationMethod != "none" || !sameRegistration(updated.Client.SubjectRegistration, x.client.SubjectRegistration) || !slices.Equal(updated.Client.Redirects, request.Redirects) || !slices.Equal(updated.Client.PostLogoutRedirects, request.PostLogoutRedirects) {
		t.Fatal("public pairwise update changed original subject/class or exact replacement", err)
	}
	requirePublicUpdateState(t, x.f, x.client, "2", "active", 1)
	currentMetadata, err := x.core.ClientGet(x.f.ctx, oauth.ClientReadRequest{Owner: x.client.Owner, TenantID: x.f.tenant, Session: x.f.browser, ClientID: x.client.ID})
	if err != nil || currentMetadata.Client.Version != updated.Client.Version || !sameRegistration(currentMetadata.Client.SubjectRegistration, x.client.SubjectRegistration) || !slices.Equal(currentMetadata.Client.Redirects, request.Redirects) || !slices.Equal(currentMetadata.Client.PostLogoutRedirects, request.PostLogoutRedirects) {
		t.Fatal("current native registry lost committed pairwise replacement", err)
	}
	requireRetainedConsentDenied(t, x.f, x.core, consentID)
	requireRetainedOldGrantsDenied(t, x.f, x.core, x.client, oauth.ClientAuthentication{}, code, proof, token.RefreshToken)
	if _, err := x.child.UserInfo(x.f.ctx, oauth.UserInfoRequest{ClientID: x.client.ID, AccessToken: token.AccessToken}); !errors.Is(err, oauth.ErrAccessDenied) {
		t.Fatal("old public pairwise access retained UserInfo authority", err)
	}
	_, current := consumeManagedPublicPairwise(t, x.f, x.core, x.child, updated.Client, "after-public-pairwise-update")
	if current.Subject != verified.Subject {
		t.Fatal("public metadata replacement reassigned the original pairwise subject")
	}
	var bindingsAfter int
	if err := x.f.pool.Raw().QueryRow(x.f.ctx, `SELECT count(*) FROM oauth_store.subject_bindings`).Scan(&bindingsAfter); err != nil || bindingsAfter != bindingsBefore {
		t.Fatal("public pairwise replacement minted another subject binding", err)
	}
	for range 2 {
		replayed, err := x.core.ClientUpdate(x.f.ctx, request)
		if err != nil || !replayed.Completion.Replayed || replayed.Completion.CommandID != updated.Completion.CommandID || replayed.Client.Version != 2 || !sameRegistration(replayed.Client.SubjectRegistration, x.client.SubjectRegistration) {
			t.Fatal("public pairwise replay changed original metadata or repeated mutation", err)
		}
	}
	requirePublicUpdateState(t, x.f, x.client, "2", "active", 1)
}

func TestNativePublicPairwiseClientUpdateCurrentAuthorityAndRecovery(t *testing.T) {
	for _, outcome := range []string{"denials", "outbox", "unknown"} {
		t.Run(outcome, func(t *testing.T) {
			fault := &oauthCommitFault{}
			x := publicPairwiseMutationFixture(t, fault)
			request := retainedOIDCReplacement(t, x.f, x.client, "public-pairwise-outcome-"+outcome)
			manager := x.f.oauth.Coordinator.AdmissionPolicy.Authorization.(clientManagerPolicy)
			var originalRegistration []byte
			if err := x.f.pool.Raw().QueryRow(x.f.ctx, `SELECT registration FROM oauth_store.managed_clients WHERE client_id=$1`, x.client.ID).Scan(&originalRegistration); err != nil {
				t.Fatal(err)
			}
			if outcome == "denials" {
				for _, variant := range []string{"owner", "csrf", "stale", "withdrawn", "class", "subject", "sector", "unselected"} {
					denied := request
					denied.Management.RequestKey, _ = identity.NewIdempotencyKey([]byte("public-pairwise-denied-" + variant))
					core, store := x.core, x.store
					switch variant {
					case "owner":
						denied.Management.Owner, _ = oauth.NewPlatformOwner("foreign")
					case "csrf":
						denied.Management.CSRF, _ = session.NewCSRFToken()
					case "stale":
						denied.Management.Version++
					case "withdrawn":
						manager.denied.Store(true)
					case "class":
						denied.Management.Public = false
					case "subject":
						registration, _ := oauth.NewOIDCSubjectRegistration("pairwise", "managed.example", "foreign-subjects", 1)
						denied.Management.SubjectRegistration = &registration
					case "sector":
						denied.Redirects = []string{"https://foreign.example/new"}
					case "unselected":
						config := x.f.oauth
						policy := *config.Protocol.ManagedClients
						policy.PublicPairwiseUpdates = false
						config.Protocol.ManagedClients = &policy
						var err error
						core, err = oauthpostgres.NewService(x.f.pool, config, x.f.keys)
						if err != nil {
							t.Fatal(err)
						}
						core, err = core.WithOIDC(x.child)
						if err != nil {
							t.Fatal(err)
						}
						store, err = oauthpostgres.NewStore(x.f.pool, config, x.f.keys)
						if err != nil {
							t.Fatal(err)
						}
					}
					out, err := core.ClientUpdate(x.f.ctx, denied)
					manager.denied.Store(false)
					if err == nil || out.Client.ID != "" {
						t.Fatal("public pairwise update bypassed current manager or immutable registration", variant, err)
					}
					if variant == "unselected" {
						if out, err := store.UpdateClient(x.f.ctx, oauth.ClientUpdateExecution{Request: denied, Session: originalClientRead(t, x.f).Session}); err == nil || out.Client.ID != "" {
							t.Fatal("direct native owner bypassed public pairwise update selection", err)
						}
					}
					requirePublicUpdateState(t, x.f, x.client, "1", "active", 0)
				}
			} else if outcome == "outbox" {
				if _, err := x.f.pool.Raw().Exec(x.f.ctx, `ALTER TABLE public.outbox_messages ADD CONSTRAINT refuse_public_pairwise_update CHECK(topic<>'oauth_client.configuration_changed.v1') NOT VALID`); err != nil {
					t.Fatal(err)
				}
			} else {
				fault.armed.Store(true)
			}
			out, err := x.core.ClientUpdate(x.f.ctx, request)
			if outcome == "denials" {
				if err != nil || out.Client.Version != 2 {
					t.Fatal("denials stranded genuine public pairwise replacement", err)
				}
				requirePublicUpdateState(t, x.f, x.client, "2", "active", 1)
				return
			}
			if err == nil || out.Client.ID != "" {
				t.Fatal("failed or ambiguous Work disclosed public pairwise metadata", err)
			}
			if outcome == "outbox" {
				requirePublicUpdateState(t, x.f, x.client, "1", "active", 0)
				var retainedRegistration []byte
				if err := x.f.pool.Raw().QueryRow(x.f.ctx, `SELECT registration FROM oauth_store.managed_clients WHERE client_id=$1`, x.client.ID).Scan(&retainedRegistration); err != nil || !bytes.Equal(retainedRegistration, originalRegistration) {
					t.Fatal("required-effect rollback changed original public pairwise registration", err)
				}
				return
			}
			if !fault.hit.Load() || out.Completion.Outcome != identity.CommitOutcomeUnknown || out.Completion.CommandID == "" {
				t.Fatal("actual public pairwise lost-COMMIT boundary missed")
			}
			recovery := oauthpostgres.RecoveryRequest{OperationID: "identity.oauth-server.client-update", CommandID: out.Completion.CommandID, ClientID: x.client.ID, TenantID: x.f.tenant, Session: x.f.browser}
			deadline := time.Now().Add(8 * time.Second)
			for {
				known, err := x.store.Recover(x.f.ctx, recovery)
				if err == nil && known.Outcome == identity.CommitOutcomeCommitted {
					break
				}
				if err != nil && !errors.Is(err, oauth.ErrUnavailable) || time.Now().After(deadline) {
					t.Fatal("original public pairwise update could not reconcile", err)
				}
				select {
				case <-time.After(100 * time.Millisecond):
				case <-x.f.ctx.Done():
					t.Fatal("public pairwise recovery canceled")
				}
			}
			manager.denied.Store(true)
			denied, deniedErr := x.core.ClientUpdate(x.f.ctx, request)
			manager.denied.Store(false)
			if deniedErr == nil || denied.Client.ID != "" {
				t.Fatal("public pairwise replay bypassed current manager withdrawal")
			}
			for range 2 {
				known, err := x.core.ClientUpdate(x.f.ctx, request)
				if err != nil || !known.Completion.Replayed || known.Completion.CommandID != recovery.CommandID || known.Client.Version != 2 || !sameRegistration(known.Client.SubjectRegistration, x.client.SubjectRegistration) {
					t.Fatal("original public pairwise replay changed subject or effect identity", err)
				}
			}
			requirePublicUpdateState(t, x.f, x.client, "2", "active", 1)
		})
	}
}
