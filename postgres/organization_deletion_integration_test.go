//go:build integration && oauthflow

package oauthpostgres_test

import (
	"context"
	"errors"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	oauth "github.com/faustbrian/go-oauth-server"
	oauthpostgres "github.com/faustbrian/go-oauth-server/postgres"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
)

func organizationDeletionKey(t *testing.T) identity.LifecycleAcknowledgementEvidenceKey {
	t.Helper()
	key, err := identity.NewLifecycleAcknowledgementEvidenceKey(3, [32]byte{0x5a})
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func organizationDeletionScope(t *testing.T, f organizationKeyExchangeFixture) oauthpostgres.OrganizationDeletionScope {
	t.Helper()
	cascade, err := identity.NewCascadeID()
	if err != nil {
		t.Fatal(err)
	}
	return oauthpostgres.OrganizationDeletionScope{TenantID: f.h.f.tenant, OrganizationID: string(f.id), CascadeID: cascade, Generation: 1, ContractVersion: 1,
		EventProfile: identity.LifecycleEventKernelLifecycleSHA256V1, EventID: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"}
}

func applyOrganizationDeletion(t *testing.T, ctx context.Context, f organizationKeyExchangeFixture, c *oauthpostgres.OrganizationDeletionConsumer, s oauthpostgres.OrganizationDeletionScope) (oauthpostgres.OrganizationDeletionResult, error) {
	t.Helper()
	var out oauthpostgres.OrganizationDeletionResult
	err := pgx.BeginFunc(ctx, f.h.f.pool.Raw(), func(tx pgx.Tx) error {
		var err error
		out, err = c.Apply(ctx, tx, s)
		return err
	})
	return out, err
}

// The oauth-server consumer revokes the organization API-key exchange grants
// and their tokens in bounded passes once the organization is archived, also
// when the graph no longer selects the exchange, then
// acknowledges applied at the organization's credential epoch; the
// oauth-server/oidc consumer, which holds no organization-scoped state,
// acknowledges not-applicable. A missing table is refused.
func TestOrganizationDeletionRevokesOrganizationAPIKeyGrants(t *testing.T) {
	f := organizationAPIKeyExchangeFixture(t)
	ctx := f.h.f.ctx
	var access []string
	for _, name := range []string{"org-deletion-first", "org-deletion-second", "org-deletion-third"} {
		_, wire := createOrganizationExchangeSource(t, f, name)
		issued, err := f.h.service.Token(ctx, oauth.TokenRequest{GrantType: oauth.TokenExchangeGrant, ClientID: f.h.client.ID, ClientAuthentication: f.h.basic, SubjectToken: wire, SubjectTokenType: oauth.APIKeyTokenType, Resource: f.h.client.Resource, Scopes: []string{"identity:read"}, Network: "192.0.2.10"})
		if err != nil {
			t.Fatal("issue an organization API-key exchange token", err)
		}
		token, err := issued.AccessToken.Reveal()
		if err != nil {
			t.Fatal(err)
		}
		access = append(access, token)
	}
	db := stdlib.OpenDB(*f.h.f.pool.Raw().Config().ConnConfig)
	applyOrganizationExchangeHistory(t, ctx, db, "oauth_organization_deletion_index", oauthpostgres.OrganizationDeletionAPIKeyIndexMigrationSource{Schema: "oauth_store", Version: 1})
	_ = db.Close()
	_, late := createOrganizationExchangeSource(t, f, "org-deletion-late")
	key := organizationDeletionKey(t)
	server, err := oauthpostgres.NewOrganizationDeletionConsumer(ctx, f.h.f.pool, oauthpostgres.OrganizationDeletionConfig{Schema: "oauth_store", Consumer: oauthpostgres.OrganizationDeletionOAuthServerConsumerID, APIKeyExchange: true, EvidenceKey: key, Limit: 2})
	if err != nil {
		t.Fatal(err)
	}
	// A graph that no longer selects the exchange still sweeps the grants
	// its installed storage holds, never answering not-applicable over them.
	deselected, err := oauthpostgres.NewOrganizationDeletionConsumer(ctx, f.h.f.pool, oauthpostgres.OrganizationDeletionConfig{Schema: "oauth_store", Consumer: oauthpostgres.OrganizationDeletionOAuthServerConsumerID, EvidenceKey: key, Limit: 2})
	if err != nil {
		t.Fatal(err)
	}
	scope := organizationDeletionScope(t, f)
	if _, err := applyOrganizationDeletion(t, ctx, f, server, scope); !errors.As(err, new(identity.ForbiddenError)) {
		t.Fatal("the consumer ran for an active organization", err)
	}
	if _, err := f.h.f.pool.Raw().Exec(ctx, `UPDATE organization.organizations SET state='archived' WHERE tenant_id=$1 AND organization_id=$2`, string(f.h.f.tenant), string(f.id)); err != nil {
		t.Fatal("archive the organization", err)
	}
	// Issuance fences on the organization row FOR SHARE in its own Work, so
	// once the archive commits no new organization grant can be issued.
	if issued, err := f.h.service.Token(ctx, oauth.TokenRequest{GrantType: oauth.TokenExchangeGrant, ClientID: f.h.client.ID, ClientAuthentication: f.h.basic, SubjectToken: late, SubjectTokenType: oauth.APIKeyTokenType, Resource: f.h.client.Resource, Scopes: []string{"identity:read"}, Network: "192.0.2.10"}); err == nil || issued.AccessToken != (oauth.Token{}) {
		t.Fatal("an organization grant was issued after the archive", err)
	}
	var epoch uint64
	if err := f.h.f.pool.Raw().QueryRow(ctx, `SELECT credential_version FROM organization.organizations WHERE tenant_id=$1 AND organization_id=$2`, string(f.h.f.tenant), string(f.id)).Scan(&epoch); err != nil {
		t.Fatal(err)
	}
	first, err := applyOrganizationDeletion(t, ctx, f, deselected, scope)
	if err != nil || first.Revoked != 2 || !first.Remaining || first.Acknowledgement.Valid() {
		t.Fatal("the first bounded pass, with the exchange deselected, did not revoke two grants and report more", first, err)
	}
	second, err := applyOrganizationDeletion(t, ctx, f, server, scope)
	record := second.Acknowledgement.Record()
	if err != nil || second.Revoked != 1 || second.Remaining || !second.Acknowledgement.Valid() || record.ConsumerID != "oauth-server" ||
		record.Status != identity.LifecycleAcknowledgementApplied || record.CheckpointVersion != epoch || record.CascadeID != scope.CascadeID {
		t.Fatal("the last pass did not revoke the rest and acknowledge applied at the epoch", second, err)
	}
	var active int
	if err := f.h.f.pool.Raw().QueryRow(ctx, `SELECT (SELECT count(*) FROM oauth_store.grants WHERE api_key_source#>>'{Owner,OrganizationID}'=$1 AND state='active')+
 (SELECT count(*) FROM oauth_store.artifacts a JOIN oauth_store.grants g USING(grant_id) WHERE g.api_key_source#>>'{Owner,OrganizationID}'=$1 AND a.state='active')`, string(f.id)).Scan(&active); err != nil || active != 0 {
		t.Fatal("organization grants or tokens stayed active", err, active)
	}
	for _, token := range access {
		if out, err := f.h.service.Introspect(ctx, oauth.IntrospectRequest{ClientID: f.h.client.ID, ClientAuthentication: f.h.basic, Token: token}); err != nil || out.Active {
			t.Fatal("a revoked organization token still introspects active", err)
		}
	}
	again, err := applyOrganizationDeletion(t, ctx, f, server, scope)
	if err != nil || again.Revoked != 0 || again.Remaining || again.Acknowledgement.Record().Status != identity.LifecycleAcknowledgementApplied {
		t.Fatal("a retry did not acknowledge applied again without revoking", again, err)
	}
	oidc, err := oauthpostgres.NewOrganizationDeletionConsumer(ctx, f.h.f.pool, oauthpostgres.OrganizationDeletionConfig{Schema: "oauth_store", Consumer: oauthpostgres.OrganizationDeletionOIDCConsumerID, EvidenceKey: key, Limit: 2})
	if err != nil {
		t.Fatal(err)
	}
	unselected, err := applyOrganizationDeletion(t, ctx, f, oidc, organizationDeletionScope(t, f))
	if err != nil || unselected.Acknowledgement.Record().Status != identity.LifecycleAcknowledgementNotApplicable || unselected.Acknowledgement.Record().ConsumerID != "oauth-server/oidc" {
		t.Fatal("the OIDC consumer did not acknowledge not-applicable", unselected, err)
	}
	if _, err := oauthpostgres.NewOrganizationDeletionConsumer(ctx, f.h.f.pool, oauthpostgres.OrganizationDeletionConfig{Schema: "oauth_store", Consumer: oauthpostgres.OrganizationDeletionOAuthServerConsumerID, APIKeyExchange: true, Membership: true, EvidenceKey: key, Limit: 2}); !errors.As(err, new(identity.UnavailableError)) {
		t.Fatal("a selected membership feature without its table was constructed", err)
	}
	if _, err := oauthpostgres.NewOrganizationDeletionConsumer(ctx, f.h.f.pool, oauthpostgres.OrganizationDeletionConfig{Schema: "oauth_store", Consumer: oauthpostgres.OrganizationDeletionOIDCConsumerID, Membership: true, EvidenceKey: key, Limit: 2}); !errors.As(err, new(identity.InvalidInputError)) {
		t.Fatal("the OIDC consumer accepted an organization grant feature", err)
	}
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := applyOrganizationDeletion(t, cancelled, f, server, scope); !errors.Is(err, context.Canceled) {
		t.Fatal("a cancelled pass was not the caller's cause", err)
	}
}

// An organization API-key exchange racing the archive cannot leave a grant
// behind an applied acknowledgement: the exchange's FOR SHARE on the
// organization row waits for the uncommitted archive, then finds the
// organization archived and is refused, and the sweep revokes the grant
// issued before the archive.
func TestOrganizationDeletionRacingExchangeCannotSurviveTheArchive(t *testing.T) {
	f := organizationAPIKeyExchangeFixture(t)
	ctx := f.h.f.ctx
	request := func(wire string) oauth.TokenRequest {
		return oauth.TokenRequest{GrantType: oauth.TokenExchangeGrant, ClientID: f.h.client.ID, ClientAuthentication: f.h.basic, SubjectToken: wire, SubjectTokenType: oauth.APIKeyTokenType, Resource: f.h.client.Resource, Scopes: []string{"identity:read"}, Network: "192.0.2.10"}
	}
	_, early := createOrganizationExchangeSource(t, f, "org-race-early")
	issued, err := f.h.service.Token(ctx, request(early))
	if err != nil {
		t.Fatal("issue the grant before the archive", err)
	}
	access, err := issued.AccessToken.Reveal()
	if err != nil {
		t.Fatal(err)
	}
	_, racing := createOrganizationExchangeSource(t, f, "org-race-racing")
	archive, err := f.h.f.pool.Raw().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = archive.Rollback(ctx) }()
	if _, err := archive.Exec(ctx, `UPDATE organization.organizations SET state='archived' WHERE tenant_id=$1 AND organization_id=$2`, string(f.h.f.tenant), string(f.id)); err != nil {
		t.Fatal("hold the uncommitted archive", err)
	}
	var archiver int
	if err := archive.QueryRow(ctx, `SELECT pg_backend_pid()`).Scan(&archiver); err != nil {
		t.Fatal(err)
	}
	type outcome struct {
		token oauth.Token
		err   error
	}
	done := make(chan outcome, 1)
	go func() {
		got, err := f.h.service.Token(ctx, request(racing))
		done <- outcome{got.AccessToken, err}
	}()
	// The racing exchange must be waiting on the archive's row lock.
	blocked := false
	for range 200 {
		if err := f.h.f.pool.Raw().QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_catalog.pg_stat_activity a WHERE a.wait_event_type='Lock' AND $1=ANY(pg_catalog.pg_blocking_pids(a.pid)))`, archiver).Scan(&blocked); err != nil {
			t.Fatal(err)
		}
		if blocked {
			break
		}
		select {
		case got := <-done:
			t.Fatal("the racing exchange finished without waiting for the archive", got.err)
		case <-time.After(25 * time.Millisecond):
		}
	}
	if !blocked {
		t.Fatal("the racing exchange never waited on the organization row")
	}
	if err := archive.Commit(ctx); err != nil {
		t.Fatal("commit the archive", err)
	}
	// The definite refusal of an inactive organization source, not a timeout
	// or an unrelated failure.
	if raced := <-done; !errors.Is(raced.err, oauth.ErrInvalidGrant) || raced.token != (oauth.Token{}) {
		t.Fatal("the exchange racing the archive was not refused as an invalid grant", raced.err)
	}
	consumer, err := oauthpostgres.NewOrganizationDeletionConsumer(ctx, f.h.f.pool, oauthpostgres.OrganizationDeletionConfig{Schema: "oauth_store", Consumer: oauthpostgres.OrganizationDeletionOAuthServerConsumerID, APIKeyExchange: true, EvidenceKey: organizationDeletionKey(t), Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	got, err := applyOrganizationDeletion(t, ctx, f, consumer, organizationDeletionScope(t, f))
	if err != nil || got.Remaining || got.Revoked != 1 || got.Acknowledgement.Record().Status != identity.LifecycleAcknowledgementApplied {
		t.Fatal("the sweep did not revoke the one pre-archive grant and acknowledge applied", got, err)
	}
	var active int
	if err := f.h.f.pool.Raw().QueryRow(ctx, `SELECT count(*) FROM oauth_store.grants WHERE api_key_source#>>'{Owner,OrganizationID}'=$1 AND state='active'`, string(f.id)).Scan(&active); err != nil || active != 0 {
		t.Fatal("an organization grant survived the applied acknowledgement", err, active)
	}
	if out, err := f.h.service.Introspect(ctx, oauth.IntrospectRequest{ClientID: f.h.client.ID, ClientAuthentication: f.h.basic, Token: access}); err != nil || out.Active {
		t.Fatal("the pre-archive token still introspects active", err)
	}
}
