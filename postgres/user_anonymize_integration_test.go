//go:build integration

package oauthpostgres_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
	migrationdb "github.com/faustbrian/go-migrations/v3/postgres"
	oauthpostgres "github.com/faustbrian/go-oauth-server/postgres"
	devicepostgres "github.com/faustbrian/go-oauth-server/postgres/device"
	database "github.com/faustbrian/go-postgres"
)

const anonymizeTenant = "tenant-a"

var anonymizeContract = kernel.StatusConsumerContract{Version: 1, Fingerprint: [32]byte{41}}

// anonymizeFixture installs the kernel anonymization cascade and the OAuth
// schema with every optional user-bound table, then seeds inert storage
// copies of a user's OAuth state and a neighbor's.
func anonymizeFixture(t *testing.T, profile string) (context.Context, *database.Pool) {
	t.Helper()
	ctx, pool, _ := anonymizeFixtureDB(t, profile)
	return ctx, pool
}

func anonymizeFixtureDB(t *testing.T, profile string) (context.Context, *database.Pool, *sql.DB) {
	t.Helper()
	ctx, pool, db := isolatedPostgres(t, false)
	base := kernel.StatusMigrationSource{Base: kernel.MigrationSource{}, Version: 10}
	privacy := kernel.PrivacyExportMigrationSource{Base: base, Version: 40}
	fence := kernel.UserAnonymizeFenceMigrationSource{Base: privacy, Version: 41, ValidationVersion: 42}
	history, err := (kernel.UserAnonymizeCascadeMigrationSource{Base: fence, Version: 43}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, step := range history {
		if _, err := pool.Raw().Exec(ctx, step.UpSQL()); err != nil {
			t.Fatal("kernel anonymization history", step.Name(), err)
		}
	}
	var source migrations.Source = oauthpostgres.MigrationSource{Schema: "oauth_store", Version: 7000}
	if profile != "base" {
		source = oauthpostgres.ConsentMigrationSource{Base: source, Schema: "oauth_store", Version: 7002}
		source = oauthpostgres.ClientMigrationSource{Base: source, Schema: "oauth_store", Version: 7003}
		source = oauthpostgres.ClientRotationMigrationSource{Base: source, Schema: "oauth_store", Version: 7004}
		source = oauthpostgres.SigningMigrationSource{Base: source, Schema: "oauth_store", Version: 7005}
	}
	switch profile {
	case "device":
		source = devicepostgres.MigrationSource{Base: source, Schema: "oauth_store", Version: 7006}
	case "oidc":
		source = oauthpostgres.UserInfoBearerMigrationSource{Base: source, Schema: "oauth_store", Version: 7006}
		source = oauthpostgres.PairwiseMigrationSource{Base: source, Schema: "oauth_store", Version: 7007}
		source = oauthpostgres.EndSessionMigrationSource{Base: source, Schema: "oauth_store", Version: 7008}
	}
	runOAuthAnonymizeHistory(t, ctx, db, source)
	for _, s := range []migrations.Source{oauthpostgres.UserAnonymizeMigrationSource{Schema: "oauth_store", Version: 7100}} {
		runOAuthAnonymizeSteps(t, ctx, pool, s)
	}
	switch profile {
	case "device":
		runOAuthAnonymizeSteps(t, ctx, pool, oauthpostgres.UserAnonymizeDeviceIndexMigrationSource{Schema: "oauth_store", IssuanceVersion: 7101, GrantVersion: 7102})
	case "oidc":
		runOAuthAnonymizeSteps(t, ctx, pool, oauthpostgres.UserAnonymizePairwiseIndexMigrationSource{Schema: "oauth_store", SubjectVersion: 7101, GrantVersion: 7102})
		runOAuthAnonymizeSteps(t, ctx, pool, oauthpostgres.UserAnonymizeHintIndexMigrationSource{Schema: "oauth_store", Version: 7103})
	}
	anonymizeExec(t, ctx, pool, `INSERT INTO identity.users(tenant_id,user_id,status,version) VALUES('tenant-a','user-a','active',1),('tenant-a','neighbor','active',1),('tenant-a','empty-user','active',1)`)
	for _, user := range []string{"user-a", "neighbor"} {
		seedOAuthUser(t, ctx, pool, user, profile)
	}
	return ctx, pool, db
}

func runOAuthAnonymizeHistory(t *testing.T, ctx context.Context, db *sql.DB, source migrations.Source, namespace ...string) {
	t.Helper()
	backend, err := migrationdb.New(db)
	if err != nil {
		t.Fatal(err)
	}
	owner := "oauth_server"
	if len(namespace) == 1 {
		owner = namespace[0]
	}
	backend, err = backend.ForNamespace(owner)
	if err != nil {
		t.Fatal(err)
	}
	runner, err := migrations.NewRunner(source, backend)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := runner.Up(ctx); err != nil {
		t.Fatal("OAuth history", err)
	}
}

func runOAuthAnonymizeSteps(t *testing.T, ctx context.Context, pool *database.Pool, source migrations.Source) {
	t.Helper()
	steps, err := source.Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, step := range steps {
		if _, err := pool.Raw().Exec(ctx, step.UpSQL()); err != nil {
			t.Fatal("OAuth anonymization history", step.Name(), err)
		}
	}
}

func anonymizeExec(t *testing.T, ctx context.Context, pool *database.Pool, statement string, args ...any) {
	t.Helper()
	if _, err := pool.Raw().Exec(ctx, statement, args...); err != nil {
		t.Fatal(statement, err)
	}
}

// seedOAuthUser stores inert copies of one user's OAuth state: two grants
// with an active and a consumed token, a consent, and either a pairwise
// subject, an ID-token hint and a userinfo locator, or an approved device.
func seedOAuthUser(t *testing.T, ctx context.Context, pool *database.Pool, user string, profile string) {
	t.Helper()
	seed := byte(1)
	if user == "neighbor" {
		seed = 2
	}
	digest := func(n byte) []byte { return bytes.Repeat([]byte{seed*16 + n}, 32) }
	if profile == "base" {
		anonymizeExec(t, ctx, pool, `INSERT INTO oauth_store.consents(consent_id,tenant_id,user_id,client_id,client_version,scopes,granted_at,version)
 VALUES(left($1||'-consent-aaaaaaaaaaaaaa',22),'tenant-a',$1,'client-a',1,'["openid"]',now(),1)`, user)
	} else {
		anonymizeExec(t, ctx, pool, `INSERT INTO oauth_store.consents(consent_id,tenant_id,user_id,client_id,client_version,scopes,granted_at,version,client_fingerprint)
 VALUES(left($1||'-consent-aaaaaaaaaaaaaa',22),'tenant-a',$1,'client-a',1,'["openid"]',now(),1,$2)`, user, digest(0))
	}
	for i, grant := range []string{user + "-grant-1", user + "-grant-2"} {
		anonymizeExec(t, ctx, pool, `INSERT INTO oauth_store.grants(grant_id,tenant_id,user_id,client_id,client_version,client_fingerprint,source_session,scopes,resource,state,created_at,expires_at,version)
 VALUES($1,'tenant-a',$2,'client-a',1,$3,'[{"Name":"session","Value":"s"}]','["openid"]','https://api.example',$4,now(),now()+interval '1 hour',1)`, grant, user, digest(0), map[bool]string{true: "active", false: "revoked"}[i == 0])
		state := "active"
		if i == 1 {
			state = "consumed"
		}
		anonymizeExec(t, ctx, pool, `INSERT INTO oauth_store.artifacts(artifact_id,digest_version,digest,kind,client_id,grant_id,parent_artifact_id,issued_by,created_at,expires_at,state,transition_command,replay_command,consumed_by,payload)
 VALUES($1,1,$2,1,'client-a',$3,NULL,'issuer',now(),now()+interval '1 minute',$4,'transition','replay',CASE WHEN $4='consumed' THEN 'consumer' END,
 jsonb_build_object('Schema',1,'Request',jsonb_build_object('LoginHint',$5::text||'@example.com'),'Scopes',jsonb_build_array('openid'),'Subject','pairwise-'||$5::text))`,
			grant+"-code", digest(byte(1+i)), grant, state, user)
	}
	if profile == "base" {
		return
	}
	if profile == "device" {
		anonymizeExec(t, ctx, pool, `INSERT INTO oauth_store.devices(device_id,tenant_id,client_id,lookup_version,device_digest,user_digest,state,version,last_command,created_at,expires_at,next_poll_at,interval_seconds,details)
 VALUES(left($1||'-device-aaaaaaaaaaaaaaaa',22),'tenant-a','client-a',1,$2,$3,'approved',2,'approve',now(),now()+interval '5 minutes',now(),5,
 jsonb_build_object('Scopes',jsonb_build_array('openid'),'Issuance',jsonb_build_object('User',$1::text),'Grant',jsonb_build_object('User',$1::text)))`, user, digest(5), digest(6))
		return
	}
	anonymizeExec(t, ctx, pool, `INSERT INTO oauth_store.subject_keys(context_id,issuer,environment,policy_id,policy_version,key_version,commitment,envelope)
 VALUES($1,'https://issuer.example','test','policy',1,1,$1,'\x01') ON CONFLICT DO NOTHING`, bytes.Repeat([]byte{7}, 32))
	subject := "subject-" + user + "-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	anonymizeExec(t, ctx, pool, `INSERT INTO oauth_store.subject_bindings(context_id,issuer,environment,tenant_id,sector_host,user_id,policy_id,policy_version,origin_key_version,subject)
 VALUES($1,'https://issuer.example','test','tenant-a','rp.example',$2,'policy',1,1,left($3,43))`, bytes.Repeat([]byte{7}, 32), user, subject)
	anonymizeExec(t, ctx, pool, `INSERT INTO oauth_store.grant_subject_bindings(grant_id,context_id,issuer,environment,tenant_id,sector_host,user_id)
 VALUES($1,$2,'https://issuer.example','test','tenant-a','rp.example',$3)`, user+"-grant-1", bytes.Repeat([]byte{7}, 32), user)
	anonymizeExec(t, ctx, pool, `INSERT INTO oauth_store.issued_id_token_hints(digest,grant_id,tenant_id,client_id,command_id,projection)
 VALUES($1,$2,'tenant-a','client-a',$2,jsonb_build_object('email',$3::text||'@example.com'))`, digest(9), user+"-grant-1", user)
	anonymizeExec(t, ctx, pool, `INSERT INTO oauth_store.userinfo_bearer_locators(digest_version,digest,artifact_id) VALUES(1,$1,$2)`, digest(10), user+"-grant-1-code")
}

// oauthRows digests every OAuth row of one user in the installed tables.
func oauthRows(t *testing.T, ctx context.Context, pool *database.Pool, user string) string {
	t.Helper()
	var devices, pairwise bool
	if err := pool.Raw().QueryRow(ctx, `SELECT to_regclass('oauth_store.devices') IS NOT NULL,to_regclass('oauth_store.subject_bindings') IS NOT NULL`).Scan(&devices, &pairwise); err != nil {
		t.Fatal(err)
	}
	query := `SELECT md5(
 COALESCE((SELECT jsonb_agg(to_jsonb(g) ORDER BY g.grant_id)::text FROM oauth_store.grants g WHERE g.user_id=$1),'')||
 COALESCE((SELECT jsonb_agg(to_jsonb(a) ORDER BY a.artifact_id)::text FROM oauth_store.artifacts a JOIN oauth_store.grants g USING(grant_id) WHERE g.user_id=$1),'')||
 COALESCE((SELECT jsonb_agg(to_jsonb(c) ORDER BY c.consent_id)::text FROM oauth_store.consents c WHERE c.user_id=$1),'')`
	if devices {
		query += `||COALESCE((SELECT jsonb_agg(to_jsonb(d) ORDER BY d.device_id)::text FROM oauth_store.devices d WHERE d.device_id LIKE $1||'-%'),'')`
	}
	if pairwise {
		query += `||COALESCE((SELECT jsonb_agg(to_jsonb(b) ORDER BY b.subject)::text FROM oauth_store.subject_bindings b WHERE b.user_id=$1),'')`
	}
	var digest string
	if err := pool.Raw().QueryRow(ctx, query+`)`, user).Scan(&digest); err != nil {
		t.Fatal(err)
	}
	return digest
}

func anonymizeConfig(t *testing.T, consumer string) oauthpostgres.UserAnonymizeConfig {
	t.Helper()
	key, err := identity.NewLifecycleAcknowledgementEvidenceKey(5, [32]byte{5})
	if err != nil {
		t.Fatal(err)
	}
	return oauthpostgres.UserAnonymizeConfig{Schema: "oauth_store", Consumer: consumer, MaximumDuration: 3 * time.Second, ConsumerContract: anonymizeContract,
		RetentionPolicyVersion: 7, CurrentKeyVersion: 5, RetainedKeys: map[uint32]identity.LifecycleAcknowledgementEvidenceKey{5: key}}
}

// admitAnonymization records the committed admission and pending cascade for
// user, held under a lawful hold, with both OAuth consumers frozen, as the
// kernel coordinator would.
func admitAnonymization(t *testing.T, ctx context.Context, pool *database.Pool, user string, seed byte) kernel.UserAnonymizeCascadeScope {
	t.Helper()
	cascade, err := identity.NewCascadeID()
	if err != nil {
		t.Fatal(err)
	}
	command := bytes.Repeat([]byte{seed}, 16)
	// The kernel derives the trigger event from the admission command.
	frame := []byte("\xa4eclassilifecycleeindex\x00gprofileuidentity-effect-id-v1jcommand_idv" + base64.RawURLEncoding.EncodeToString(command))
	event := sha256.Sum256(frame)
	anonymizeExec(t, ctx, pool, `UPDATE identity.users SET status='suspended',version=version+1,authority_version=authority_version+1,privacy_epoch=2,
 privacy_disposition='anonymization-pending',legal_hold=true,legal_hold_version=2 WHERE tenant_id='tenant-a' AND user_id=$1`, user)
	anonymizeExec(t, ctx, pool, `WITH claim AS (
 INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields)
 VALUES($1,'tenant-a','identity.user.anonymize',decode(repeat('01',32),'hex'),1,decode('01','hex'))
 RETURNING command_id,tenant_id,purpose
 ) INSERT INTO identity.commands(tenant_id,purpose,command_id,state,generation,attempt,lease_owner,lease_until,
 heartbeat_at,created_at,updated_at,result_version,terminal_class,result,terminal_at)
 SELECT tenant_id,purpose,command_id,'committed',1,1,command_id,now(),now(),now(),now(),1,'committed',decode('01','hex'),now() FROM claim`, command)
	anonymizeExec(t, ctx, pool, `WITH admitted AS (
 INSERT INTO identity.user_anonymize_cascades(tenant_id,cascade_id,generation,user_id,command_key,operation,manifest_version,manifest_fingerprint,
 before_user_version,user_version,before_authority_version,authority_version,before_privacy_epoch,privacy_epoch,
 legal_hold,legal_hold_version,retention_policy_version,trigger_event_id,trigger_event_type,trigger_schema_version,requested_at,deadline,state)
 SELECT tenant_id,$2,1,user_id,$3,'identity.user.anonymize','identity-lifecycle-consumers-v1',
 decode(repeat('01',32),'hex'),version-1,version,authority_version-1,authority_version,1,2,true,2,7,$5,'identity.anonymization_requested.v1',1,now(),now()+interval '1 hour','pending'
 FROM identity.users WHERE tenant_id='tenant-a' AND user_id=$1
 RETURNING tenant_id,cascade_id,generation
 ) INSERT INTO identity.user_anonymize_consumers(tenant_id,cascade_id,generation,ordinal,consumer_id,contract_version,contract_fingerprint)
 SELECT tenant_id,cascade_id,generation,0,'oauth-server',1,$4::bytea FROM admitted UNION ALL
 SELECT tenant_id,cascade_id,generation,1,'oauth-server/oidc',1,$4::bytea FROM admitted`, user, string(cascade), command, anonymizeContract.Fingerprint[:], hex.EncodeToString(event[:]))
	return kernel.UserAnonymizeCascadeScope{TenantID: anonymizeTenant, UserID: identity.UserID(user), CascadeID: cascade, Generation: 1}
}

func releaseAnonymizeHold(t *testing.T, ctx context.Context, pool *database.Pool, user string) {
	t.Helper()
	anonymizeExec(t, ctx, pool, `UPDATE identity.users SET legal_hold=false,legal_hold_version=legal_hold_version+1 WHERE tenant_id='tenant-a' AND user_id=$1`, user)
}

// drainAnonymization contributes one row per call until the consumer
// acknowledges, proving partial batches disclose no acknowledgement.
func drainAnonymization(t *testing.T, ctx context.Context, worker *oauthpostgres.UserAnonymizeContributor, scope kernel.UserAnonymizeCascadeScope) (oauthpostgres.UserAnonymizeResult, int) {
	t.Helper()
	var result oauthpostgres.UserAnonymizeResult
	calls := 0
	for result.State != oauthpostgres.UserAnonymizeApplied && result.State != oauthpostgres.UserAnonymizeNotApplicable {
		if calls++; calls > 32 {
			t.Fatal("erasure did not converge", result.State)
		}
		var err error
		result, err = worker.Contribute(ctx, scope, 1)
		if err != nil || result.Held {
			t.Fatal("bounded erasure batch", result.State, err)
		}
		if result.State == oauthpostgres.UserAnonymizePending && result.Acknowledgement.Valid() {
			t.Fatal("partial erasure disclosed an acknowledgement")
		}
	}
	return result, calls
}

// assertAnonymizeEvidence proves exact retries, Status and the completion
// source return the original acknowledgement, a foreign scope proves
// nothing, and the checkpoint is immutable.
func assertAnonymizeEvidence(t *testing.T, ctx context.Context, pool *database.Pool, worker *oauthpostgres.UserAnonymizeContributor, scope kernel.UserAnonymizeCascadeScope, result oauthpostgres.UserAnonymizeResult) {
	t.Helper()
	wire, _ := result.Acknowledgement.MarshalBinary()
	replay, err := worker.Contribute(ctx, scope, 1)
	replayWire, _ := replay.Acknowledgement.MarshalBinary()
	if err != nil || replay.State != result.State || !bytes.Equal(wire, replayWire) {
		t.Fatal("retry did not return the original acknowledgement", err)
	}
	status, err := worker.Status(ctx, scope)
	statusWire, _ := status.MarshalBinary()
	if err != nil || !bytes.Equal(wire, statusWire) {
		t.Fatal("status did not authenticate the original acknowledgement", err)
	}
	tx, err := pool.Raw().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	read, err := worker.ReadUserAnonymizeCompletion(ctx, tx, scope)
	readWire, _ := read.MarshalBinary()
	_ = tx.Rollback(ctx)
	if err != nil || !bytes.Equal(wire, readWire) {
		t.Fatal("completion source did not read the original acknowledgement", err)
	}
	foreign := scope
	foreign.UserID = "neighbor"
	if _, err := worker.Status(ctx, foreign); !errors.Is(err, oauthpostgres.ErrUserAnonymizeCheckpointAbsent) {
		t.Fatal("foreign scope read another checkpoint", err)
	}
	if _, err := pool.Raw().Exec(ctx, `UPDATE oauth_store.user_anonymizations SET erased=erased+1 WHERE acknowledgement IS NOT NULL`); err == nil {
		t.Fatal("completed checkpoint was rewritten")
	}
}

// Both consumers erase the W2 set of the user's OAuth and OIDC state through
// bounded batches, leave the neighbor untouched, keep the replay evidence and
// acknowledge once; a user without rows acknowledges not-applicable.
func TestUserAnonymizeErasesOAuthAndOIDCStateAndAcknowledgesOnce(t *testing.T) {
	ctx, pool := anonymizeFixture(t, "oidc")
	neighbor := oauthRows(t, ctx, pool, "neighbor")
	scope := admitAnonymization(t, ctx, pool, "user-a", 1)
	server, err := oauthpostgres.NewUserAnonymizeContributor(pool, anonymizeConfig(t, oauthpostgres.UserAnonymizeOAuthServerConsumerID))
	if err != nil {
		t.Fatal(err)
	}
	oidc, err := oauthpostgres.NewUserAnonymizeContributor(pool, anonymizeConfig(t, oauthpostgres.UserAnonymizeOIDCConsumerID))
	if err != nil {
		t.Fatal(err)
	}
	// The lawful hold keeps every row and discloses no acknowledgement.
	before := oauthRows(t, ctx, pool, "user-a")
	for _, worker := range []*oauthpostgres.UserAnonymizeContributor{server, oidc} {
		if held, err := worker.Contribute(ctx, scope, 1); err != nil || held.State != oauthpostgres.UserAnonymizePending || !held.Held || held.Acknowledgement.Valid() {
			t.Fatal("held anonymization did not stay pending", held.State, err)
		}
	}
	if oauthRows(t, ctx, pool, "user-a") != before {
		t.Fatal("held anonymization erased state")
	}
	releaseAnonymizeHold(t, ctx, pool, "user-a")
	result, calls := drainAnonymization(t, ctx, server, scope)
	if result.State != oauthpostgres.UserAnonymizeApplied || calls < 4 {
		t.Fatal("oauth-server erasure", result.State, calls)
	}
	oidcResult, oidcCalls := drainAnonymization(t, ctx, oidc, scope)
	if oidcResult.State != oauthpostgres.UserAnonymizeApplied || oidcCalls < 4 {
		t.Fatal("oauth-server/oidc erasure", oidcResult.State, oidcCalls)
	}
	var liveGrants, liveArtifacts, personalPayloads, liveConsents, grants, artifacts, consents, subjects, grantSubjects, hints, locators, keys int
	if err := pool.Raw().QueryRow(ctx, `SELECT
 (SELECT count(*) FROM oauth_store.grants WHERE user_id='user-a' AND state='active'),
 (SELECT count(*) FROM oauth_store.artifacts a JOIN oauth_store.grants g USING(grant_id) WHERE g.user_id='user-a' AND a.state='active'),
 (SELECT count(*) FROM oauth_store.artifacts a JOIN oauth_store.grants g USING(grant_id) WHERE g.user_id='user-a' AND a.payload ?| ARRAY['Request','Subject','AccountSelection']),
 (SELECT count(*) FROM oauth_store.consents WHERE user_id='user-a' AND state='active'),
 (SELECT count(*) FROM oauth_store.grants WHERE user_id='user-a'),
 (SELECT count(*) FROM oauth_store.artifacts a JOIN oauth_store.grants g USING(grant_id) WHERE g.user_id='user-a' AND a.payload ? 'Scopes'),
 (SELECT count(*) FROM oauth_store.consents WHERE user_id='user-a' AND revoked_command IS NOT NULL),
 (SELECT count(*) FROM oauth_store.subject_bindings WHERE user_id='user-a'),
 (SELECT count(*) FROM oauth_store.grant_subject_bindings WHERE user_id='user-a'),
 (SELECT count(*) FROM oauth_store.issued_id_token_hints WHERE grant_id LIKE 'user-a-%'),
 (SELECT count(*) FROM oauth_store.userinfo_bearer_locators WHERE artifact_id LIKE 'user-a-%'),
 (SELECT count(*) FROM oauth_store.subject_keys)`).Scan(&liveGrants, &liveArtifacts, &personalPayloads, &liveConsents, &grants, &artifacts, &consents, &subjects, &grantSubjects, &hints, &locators, &keys); err != nil {
		t.Fatal(err)
	}
	if liveGrants != 0 || liveArtifacts != 0 || personalPayloads != 0 || liveConsents != 0 || subjects != 0 || grantSubjects != 0 || hints != 0 || locators != 0 {
		t.Fatal("erasure left personal or live state", liveGrants, liveArtifacts, personalPayloads, liveConsents, subjects, grantSubjects, hints, locators)
	}
	if grants != 2 || artifacts != 2 || consents != 1 || keys != 1 {
		t.Fatal("erasure dropped replay evidence or pairwise keys", grants, artifacts, consents, keys)
	}
	if oauthRows(t, ctx, pool, "neighbor") != neighbor {
		t.Fatal("erasure touched another user")
	}
	for _, check := range []struct {
		worker *oauthpostgres.UserAnonymizeContributor
		result oauthpostgres.UserAnonymizeResult
		id     string
	}{{server, result, "oauth-server"}, {oidc, oidcResult, "oauth-server/oidc"}} {
		record := check.result.Acknowledgement.Record()
		if record.ConsumerID != check.id || record.Status != identity.LifecycleAcknowledgementApplied || record.CheckpointVersion < 4 {
			t.Fatal("acknowledgement shape", record.ConsumerID, record.Status, record.CheckpointVersion)
		}
		assertAnonymizeEvidence(t, ctx, pool, check.worker, scope, check.result)
	}

	// A user with no OAuth rows acknowledges not-applicable, never silence.
	empty := admitAnonymization(t, ctx, pool, "empty-user", 3)
	releaseAnonymizeHold(t, ctx, pool, "empty-user")
	for _, worker := range []*oauthpostgres.UserAnonymizeContributor{server, oidc} {
		none, err := worker.Contribute(ctx, empty, 8)
		if err != nil || none.State != oauthpostgres.UserAnonymizeNotApplicable || none.Acknowledgement.Record().Status != identity.LifecycleAcknowledgementNotApplicable {
			t.Fatal("absent state did not acknowledge not-applicable", none.State, err)
		}
	}
}

// The device table is erased whenever installed: the user's approved device
// is cancelled and loses its issuance and grant provenance. Without pairwise,
// logout or userinfo storage, oauth-server/oidc holds no row of the user and
// acknowledges not-applicable.
func TestUserAnonymizeCancelsDevicesAndAnswersFromInstalledStorage(t *testing.T) {
	ctx, pool := anonymizeFixture(t, "device")
	neighbor := oauthRows(t, ctx, pool, "neighbor")
	scope := admitAnonymization(t, ctx, pool, "user-a", 1)
	releaseAnonymizeHold(t, ctx, pool, "user-a")
	server, err := oauthpostgres.NewUserAnonymizeContributor(pool, anonymizeConfig(t, oauthpostgres.UserAnonymizeOAuthServerConsumerID))
	if err != nil {
		t.Fatal(err)
	}
	if result, _ := drainAnonymization(t, ctx, server, scope); result.State != oauthpostgres.UserAnonymizeApplied {
		t.Fatal("oauth-server erasure", result.State)
	}
	var named, cancelled, retained int
	if err := pool.Raw().QueryRow(ctx, `SELECT
 (SELECT count(*) FROM oauth_store.devices WHERE details ?| ARRAY['Issuance','Grant'] AND details::text LIKE '%user-a%'),
 (SELECT count(*) FROM oauth_store.devices WHERE device_id LIKE 'user-a-%' AND state='cancelled' AND version=3 AND last_command<>'approve'),
 (SELECT count(*) FROM oauth_store.devices WHERE device_id LIKE 'user-a-%' AND details ? 'Scopes' AND octet_length(user_digest)=32)`).Scan(&named, &cancelled, &retained); err != nil {
		t.Fatal(err)
	}
	if named != 0 || cancelled != 1 || retained != 1 {
		t.Fatal("device erasure", named, cancelled, retained)
	}
	if oauthRows(t, ctx, pool, "neighbor") != neighbor {
		t.Fatal("erasure touched another user")
	}
	oidc, err := oauthpostgres.NewUserAnonymizeContributor(pool, anonymizeConfig(t, oauthpostgres.UserAnonymizeOIDCConsumerID))
	if err != nil {
		t.Fatal(err)
	}
	none, err := oidc.Contribute(ctx, scope, 8)
	if err != nil || none.State != oauthpostgres.UserAnonymizeNotApplicable {
		t.Fatal("oidc without its storage did not acknowledge not-applicable", none.State, err)
	}
	// Missing required storage is a broken deployment, never not-applicable:
	// the checkpoint is present, so the refusal comes from the storage plan.
	anonymizeExec(t, ctx, pool, `ALTER TABLE oauth_store.artifacts RENAME TO artifacts_moved`)
	other := admitAnonymization(t, ctx, pool, "empty-user", 3)
	releaseAnonymizeHold(t, ctx, pool, "empty-user")
	var unavailable identity.UnavailableError
	for _, worker := range []*oauthpostgres.UserAnonymizeContributor{server, oidc} {
		if _, err := worker.Contribute(ctx, other, 8); !errors.As(err, &unavailable) {
			t.Fatal("missing storage was not unavailable", err)
		}
	}
	if _, err := server.Status(ctx, scope); err != nil {
		t.Fatal("the retained checkpoint stays readable", err)
	}
}

// Without the consent-withdrawal history, as in a user API-key exchange
// schema, grants and tokens are revoked and the user's consent rows are
// deleted, since nothing references them there.
func TestUserAnonymizeWithoutConsentHistoryDeletesConsents(t *testing.T) {
	ctx, pool := anonymizeFixture(t, "base")
	neighbor := oauthRows(t, ctx, pool, "neighbor")
	scope := admitAnonymization(t, ctx, pool, "user-a", 1)
	releaseAnonymizeHold(t, ctx, pool, "user-a")
	server, err := oauthpostgres.NewUserAnonymizeContributor(pool, anonymizeConfig(t, oauthpostgres.UserAnonymizeOAuthServerConsumerID))
	if err != nil {
		t.Fatal(err)
	}
	result, _ := drainAnonymization(t, ctx, server, scope)
	if result.State != oauthpostgres.UserAnonymizeApplied {
		t.Fatal("oauth-server erasure", result.State)
	}
	var consents, liveGrants, liveArtifacts, grants int
	if err := pool.Raw().QueryRow(ctx, `SELECT
 (SELECT count(*) FROM oauth_store.consents WHERE user_id='user-a'),
 (SELECT count(*) FROM oauth_store.grants WHERE user_id='user-a' AND state='active'),
 (SELECT count(*) FROM oauth_store.artifacts a JOIN oauth_store.grants g USING(grant_id) WHERE g.user_id='user-a' AND (a.state='active' OR a.payload ? 'Request')),
 (SELECT count(*) FROM oauth_store.grants WHERE user_id='user-a')`).Scan(&consents, &liveGrants, &liveArtifacts, &grants); err != nil {
		t.Fatal(err)
	}
	if consents != 0 || liveGrants != 0 || liveArtifacts != 0 || grants != 2 {
		t.Fatal("erasure without consent history", consents, liveGrants, liveArtifacts, grants)
	}
	if oauthRows(t, ctx, pool, "neighbor") != neighbor {
		t.Fatal("erasure touched another user")
	}
	assertAnonymizeEvidence(t, ctx, pool, server, scope, result)
}

// Every composed user-bearing schema is swept under one checkpoint: a
// retained user API-key exchange schema beside the OIDC schema, without the
// consent history, loses the user's live grants, tokens and consents too,
// and one combined acknowledgement is recorded.
func TestUserAnonymizeSweepsEveryUserBearingSchema(t *testing.T) {
	ctx, pool, db := anonymizeFixtureDB(t, "oidc")
	runOAuthAnonymizeHistory(t, ctx, db, oauthpostgres.MigrationSource{Schema: "oauth_retained", Version: 1}, "oauth_retained")
	anonymizeExec(t, ctx, pool, `INSERT INTO oauth_retained.grants(grant_id,tenant_id,user_id,client_id,client_version,client_fingerprint,source_session,scopes,resource,state,created_at,expires_at,version)
 SELECT grant_id,tenant_id,user_id,client_id,client_version,client_fingerprint,source_session,scopes,resource,state,created_at,expires_at,version FROM oauth_store.grants`)
	anonymizeExec(t, ctx, pool, `INSERT INTO oauth_retained.artifacts(artifact_id,digest_version,digest,kind,client_id,grant_id,parent_artifact_id,issued_by,created_at,expires_at,state,transition_command,replay_command,consumed_by,payload)
 SELECT artifact_id,digest_version,digest,kind,client_id,grant_id,parent_artifact_id,issued_by,created_at,expires_at,state,transition_command,replay_command,consumed_by,payload FROM oauth_store.artifacts`)
	anonymizeExec(t, ctx, pool, `INSERT INTO oauth_retained.consents(consent_id,tenant_id,user_id,client_id,client_version,scopes,granted_at,version)
 SELECT consent_id,tenant_id,user_id,client_id,client_version,scopes,granted_at,version FROM oauth_store.consents`)
	retainedNeighbor := func() string {
		var digest string
		if err := pool.Raw().QueryRow(ctx, `SELECT md5(COALESCE((SELECT jsonb_agg(to_jsonb(g) ORDER BY g.grant_id)::text FROM oauth_retained.grants g WHERE g.user_id='neighbor'),'')||
 COALESCE((SELECT jsonb_agg(to_jsonb(a) ORDER BY a.artifact_id)::text FROM oauth_retained.artifacts a JOIN oauth_retained.grants g USING(grant_id) WHERE g.user_id='neighbor'),'')||
 COALESCE((SELECT jsonb_agg(to_jsonb(c) ORDER BY c.consent_id)::text FROM oauth_retained.consents c WHERE c.user_id='neighbor'),''))`).Scan(&digest); err != nil {
			t.Fatal(err)
		}
		return digest
	}
	neighbor := retainedNeighbor()
	scope := admitAnonymization(t, ctx, pool, "user-a", 1)
	releaseAnonymizeHold(t, ctx, pool, "user-a")
	config := anonymizeConfig(t, oauthpostgres.UserAnonymizeOAuthServerConsumerID)
	config.RetainedSchemas = []string{"oauth_retained"}
	server, err := oauthpostgres.NewUserAnonymizeContributor(pool, config)
	if err != nil {
		t.Fatal(err)
	}
	result, calls := drainAnonymization(t, ctx, server, scope)
	if result.State != oauthpostgres.UserAnonymizeApplied || calls < 8 {
		t.Fatal("combined erasure", result.State, calls)
	}
	var live, consents, checkpoints int
	if err := pool.Raw().QueryRow(ctx, `SELECT
 (SELECT count(*) FROM oauth_retained.grants WHERE user_id='user-a' AND state='active')+
 (SELECT count(*) FROM oauth_retained.artifacts a JOIN oauth_retained.grants g USING(grant_id) WHERE g.user_id='user-a' AND (a.state='active' OR a.payload ? 'Request'))+
 (SELECT count(*) FROM oauth_store.grants WHERE user_id='user-a' AND state='active'),
 (SELECT count(*) FROM oauth_retained.consents WHERE user_id='user-a'),
 (SELECT count(*) FROM oauth_store.user_anonymizations WHERE user_id='user-a')`).Scan(&live, &consents, &checkpoints); err != nil {
		t.Fatal(err)
	}
	if live != 0 || consents != 0 || checkpoints != 1 {
		t.Fatal("combined erasure left state or split the checkpoint", live, consents, checkpoints)
	}
	if retainedNeighbor() != neighbor {
		t.Fatal("erasure touched another user")
	}
	assertAnonymizeEvidence(t, ctx, pool, server, scope, result)
	// A retained schema missing its required storage refuses the consumer.
	anonymizeExec(t, ctx, pool, `ALTER TABLE oauth_retained.grants RENAME TO grants_moved`)
	other := admitAnonymization(t, ctx, pool, "empty-user", 3)
	releaseAnonymizeHold(t, ctx, pool, "empty-user")
	var unavailable identity.UnavailableError
	if _, err := server.Contribute(ctx, other, 8); !errors.As(err, &unavailable) {
		t.Fatal("missing retained storage was not unavailable", err)
	}
}
