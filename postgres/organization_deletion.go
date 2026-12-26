package oauthpostgres

import (
	"context"
	"errors"
	"math"
	"strconv"
	"strings"
	"time"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
	database "github.com/faustbrian/go-postgres"
	"github.com/jackc/pgx/v5"
)

// The organization deletion consumers of this OAuth server schema, by their
// IDs in an organization deletion manifest.
const (
	// OrganizationDeletionOAuthServerConsumerID revokes the grants an
	// organization's authority issued: those of its API-key exchange and the
	// session-access grants of a membership of it.
	OrganizationDeletionOAuthServerConsumerID = "oauth-server"
	// OrganizationDeletionOIDCConsumerID holds no organization-scoped state:
	// OIDC clients, consents and subjects carry no organization, so it
	// acknowledges not-applicable.
	OrganizationDeletionOIDCConsumerID = "oauth-server/oidc"
)

// OrganizationDeletionScope names one admitted organization deletion and the
// lifecycle event its acknowledgement must cite.
type OrganizationDeletionScope struct {
	TenantID        identity.TenantID
	OrganizationID  string
	CascadeID       identity.CascadeID
	Generation      uint64
	ContractVersion uint32
	EventProfile    identity.LifecycleEventProfileV1
	EventID         string
}

// OrganizationDeletionResult reports one bounded pass. Acknowledgement is
// valid only when Remaining is false.
type OrganizationDeletionResult struct {
	Revoked         int
	Remaining       bool
	Acknowledgement identity.LifecycleAcknowledgementV1
}

// OrganizationDeletionConfig is trusted composition input. Consumer is one of
// the two consumer IDs. For oauth-server, APIKeyExchange and Membership report
// whether the graph composes the organization API-key exchange and
// session-access membership, the features that issue organization grants in
// Schema: their storage must then exist. The oauth-server consumer sweeps
// whichever of that storage is installed, selected or not, since a feature
// deselected later leaves its grants in place; oauth-server/oidc selects
// neither and holds no organization grant. Limit bounds one pass; EvidenceKey
// seals the acknowledgements.
type OrganizationDeletionConfig struct {
	Schema         string
	Consumer       string
	APIKeyExchange bool
	Membership     bool
	EvidenceKey    identity.LifecycleAcknowledgementEvidenceKey
	Limit          int
}

// OrganizationDeletionConsumer revokes the active grants a deleted
// organization's authority issued, with their active tokens, and acknowledges
// the deletion once none remain. It runs inside the caller's transaction,
// which must also record the acknowledgement with the organization owner, so
// the revocation and the acknowledgement commit together. Revocation is the
// storage effect of a grant family revocation: the grant and its active
// tokens become revoked. It owns no goroutine.
type OrganizationDeletionConsumer struct {
	pool   *database.Pool
	schema string
	config OrganizationDeletionConfig
	now    func() time.Time
}

// NewOrganizationDeletionConsumer validates its configuration and verifies
// the installed schema it needs. A missing table or column is a broken
// deployment and is refused as unavailable.
func NewOrganizationDeletionConsumer(ctx context.Context, pool *database.Pool, c OrganizationDeletionConfig) (*OrganizationDeletionConsumer, error) {
	if ctx == nil || pool == nil || pool.Raw() == nil || !validSchema(c.Schema) || c.Consumer != OrganizationDeletionOAuthServerConsumerID && c.Consumer != OrganizationDeletionOIDCConsumerID ||
		c.Consumer == OrganizationDeletionOIDCConsumerID && (c.APIKeyExchange || c.Membership) ||
		c.EvidenceKey == (identity.LifecycleAcknowledgementEvidenceKey{}) || c.Limit < 1 || c.Limit > 1000 {
		return nil, identity.InvalidInputError{Field: "oauth_organization_deletion"}
	}
	consumer := &OrganizationDeletionConsumer{pool: pool, schema: pgx.Identifier{c.Schema}.Sanitize(), config: c, now: time.Now}
	if _, err := consumer.storage(ctx, pool.Raw()); err != nil {
		return nil, err
	}
	return consumer, nil
}

// organizationDeletionStorage is the installed storage of organization grants.
type organizationDeletionStorage struct{ apiKeys, memberships bool }

// storage verifies the grants, artifacts and organization tables and reports
// which organization grant storage is installed: the API-key source column
// and the session-access membership table. Storage a selected feature needs
// must exist, else it is a broken deployment refused as unavailable; storage
// that exists is always swept, selected or not, since a feature deselected
// later leaves its grants in place.
func (c *OrganizationDeletionConsumer) storage(ctx context.Context, q interface {
	QueryRow(context.Context, string, ...any) pgx.Row
}) (organizationDeletionStorage, error) {
	var base bool
	var got organizationDeletionStorage
	if err := q.QueryRow(ctx, organizationDeletionStorageSQL, c.config.Schema).Scan(&base, &got.apiKeys, &got.memberships); err != nil {
		return got, organizationDeletionError(ctx)
	}
	if !base || c.config.APIKeyExchange && !got.apiKeys || c.config.Membership && !got.memberships {
		return got, identity.UnavailableError{}
	}
	if c.config.Consumer == OrganizationDeletionOIDCConsumerID {
		got = organizationDeletionStorage{}
	}
	return got, nil
}

// organizationDeletionStorageSQL reports whether the grants, artifacts and
// organization tables exist, then whether the API-key source column and the
// session-access membership table exist.
const organizationDeletionStorageSQL = `SELECT pg_catalog.to_regclass(pg_catalog.quote_ident($1)||'.grants') IS NOT NULL
 AND pg_catalog.to_regclass(pg_catalog.quote_ident($1)||'.artifacts') IS NOT NULL
 AND pg_catalog.to_regclass('organization.organizations') IS NOT NULL,
 EXISTS(SELECT 1 FROM pg_catalog.pg_attribute a WHERE a.attrelid=pg_catalog.to_regclass(pg_catalog.quote_ident($1)||'.grants') AND a.attname='api_key_source' AND a.attnum>0 AND NOT a.attisdropped),
 pg_catalog.to_regclass(pg_catalog.quote_ident($1)||'.session_access_memberships') IS NOT NULL`

// Apply revokes at most Limit active grants of the deleted organization and
// their active tokens. When none remain it seals the acknowledgement with the
// organization's credential epoch as its checkpoint, read and share-locked in
// the same transaction from the organization owner's table, which must show
// the organization archived or deleted, else it is refused as forbidden. The
// status is applied when the installed storage ever held a grant of the
// organization, and not-applicable when it never did or no organization grant
// storage is installed. Otherwise the caller runs another pass. The installed schema is
// verified again, so a dropped table fails closed as unavailable.
func (c *OrganizationDeletionConsumer) Apply(ctx context.Context, tx pgx.Tx, s OrganizationDeletionScope) (OrganizationDeletionResult, error) {
	if ctx == nil || c == nil || tx == nil || !organizationDeletionID(string(s.TenantID)) || !organizationDeletionID(s.OrganizationID) || s.Generation == 0 || s.ContractVersion == 0 {
		return OrganizationDeletionResult{}, identity.InvalidInputError{Field: "oauth_organization_deletion_scope"}
	}
	if _, err := identity.ParseCascadeID(string(s.CascadeID)); err != nil {
		return OrganizationDeletionResult{}, identity.InvalidInputError{Field: "oauth_organization_deletion_scope"}
	}
	installed, err := c.storage(ctx, tx)
	if err != nil {
		return OrganizationDeletionResult{}, err
	}
	var epoch string
	if err := tx.QueryRow(ctx, `SELECT credential_version::text FROM organization.organizations WHERE tenant_id=$1 AND organization_id=$2 AND state IN('archived','deleted') FOR SHARE`,
		string(s.TenantID), s.OrganizationID).Scan(&epoch); errors.Is(err, pgx.ErrNoRows) {
		return OrganizationDeletionResult{}, identity.ForbiddenError{}
	} else if err != nil {
		return OrganizationDeletionResult{}, organizationDeletionError(ctx)
	}
	checkpoint, err := strconv.ParseUint(epoch, 10, 64)
	if err != nil || checkpoint < 2 || strconv.FormatUint(checkpoint, 10) != epoch {
		return OrganizationDeletionResult{}, identity.UnavailableError{}
	}
	var out OrganizationDeletionResult
	held := false
	// candidates is fixed SQL around the sanitized schema identifier; the
	// tenant and organization are bound as $1 and $2.
	//glippy:ignore sql-value-interpolation -- the spliced text is constant SQL and pgx.Identifier.Sanitize output, never a value
	if candidates := c.candidates(installed); candidates != "" {
		revoked, err := tx.Query(ctx, `UPDATE `+c.schema+`.grants g SET state='revoked',version=g.version+1
FROM (SELECT g.grant_id FROM `+c.schema+`.grants g WHERE g.tenant_id=$1 AND g.state='active' AND g.grant_id IN (`+candidates+`) ORDER BY g.grant_id LIMIT $3 FOR UPDATE) selected
WHERE g.grant_id=selected.grant_id RETURNING g.grant_id`, string(s.TenantID), s.OrganizationID, c.config.Limit)
		if err != nil {
			return OrganizationDeletionResult{}, organizationDeletionError(ctx)
		}
		var grants []string
		for revoked.Next() {
			var id string
			if err = revoked.Scan(&id); err != nil {
				revoked.Close()
				return OrganizationDeletionResult{}, organizationDeletionError(ctx)
			}
			grants = append(grants, id)
		}
		revoked.Close()
		if revoked.Err() != nil {
			return OrganizationDeletionResult{}, organizationDeletionError(ctx)
		}
		if len(grants) > 0 {
			if _, err = tx.Exec(ctx, `UPDATE `+c.schema+`.artifacts SET state='revoked' WHERE grant_id=ANY($1::text[]) AND state='active'`, grants); err != nil {
				return OrganizationDeletionResult{}, organizationDeletionError(ctx)
			}
		}
		out.Revoked = len(grants)
		var remaining bool
		if err = tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM `+c.schema+`.grants g WHERE g.tenant_id=$1 AND g.state='active' AND g.grant_id IN (`+candidates+`)),
 EXISTS(SELECT 1 FROM `+c.schema+`.grants g WHERE g.tenant_id=$1 AND g.grant_id IN (`+candidates+`))`, string(s.TenantID), s.OrganizationID).Scan(&remaining, &held); err != nil {
			return OrganizationDeletionResult{}, organizationDeletionError(ctx)
		}
		if remaining {
			out.Remaining = true
			return out, nil
		}
	}
	status := identity.LifecycleAcknowledgementNotApplicable
	if held {
		status = identity.LifecycleAcknowledgementApplied
	}
	ack, err := identity.SealLifecycleAcknowledgementV1(identity.LifecycleAcknowledgementSpecV1{CascadeID: s.CascadeID, Generation: s.Generation, ConsumerID: c.config.Consumer, ContractVersion: s.ContractVersion,
		EventProfile: s.EventProfile, EventID: s.EventID, EventSchemaMajor: 1, CheckpointVersion: checkpoint, MutationVersion: checkpoint,
		Status: status, OccurredAtMicroseconds: c.now().UnixMicro()}, c.config.EvidenceKey)
	if err != nil {
		return OrganizationDeletionResult{}, identity.InvalidInputError{Field: "oauth_organization_deletion_acknowledgement"}
	}
	out.Acknowledgement = ack
	return out, nil
}

// candidates selects the grant IDs of the tenant ($1) and organization ($2)
// in the installed storage: the organization's API-key exchange grants and
// the session-access grants of a membership of it, each through its own
// index. It is empty when neither storage is installed.
func (c *OrganizationDeletionConsumer) candidates(installed organizationDeletionStorage) string {
	keys := `SELECT k.grant_id FROM ` + c.schema + `.grants k WHERE k.tenant_id=$1 AND k.api_key_source IS NOT NULL AND k.api_key_source#>>'{Owner,OrganizationID}'=$2`
	members := `SELECT m.grant_id FROM ` + c.schema + `.session_access_memberships m WHERE m.organization_id=$2`
	switch {
	case installed.apiKeys && installed.memberships:
		return keys + ` UNION ALL ` + members
	case installed.apiKeys:
		return keys
	case installed.memberships:
		return members
	}
	return ""
}

func organizationDeletionID(value string) bool { return boundedText(value, 128) }

func organizationDeletionError(ctx context.Context) error {
	if cause := identity.CallerCause(ctx); cause != nil {
		return cause
	}
	return identity.UnavailableError{}
}

// OrganizationDeletionAPIKeyIndexMigrationSource and
// OrganizationDeletionMembershipIndexMigrationSource each add the one index
// the oauth-server organization deletion consumer reads that storage through:
// API-key exchange grants by tenant and owning organization, and
// session-access memberships by organization. Each is a single forward step
// built CONCURRENTLY outside a transaction, after the history that installs
// its table or column. A failed concurrent build may leave an invalid index
// and a dirty migration: inspect and recover through the migration owner,
// never by IF NOT EXISTS adoption.
type OrganizationDeletionAPIKeyIndexMigrationSource struct {
	Schema  string
	Version migrations.Version
}

// OrganizationDeletionMembershipIndexMigrationSource is described with
// OrganizationDeletionAPIKeyIndexMigrationSource.
type OrganizationDeletionMembershipIndexMigrationSource struct {
	Schema  string
	Version migrations.Version
}

// Load returns the single step without IO.
func (s OrganizationDeletionAPIKeyIndexMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	return organizationDeletionIndex(ctx, s.Schema, s.Version, "oauth_organization_deletion_api_key_index",
		`CREATE INDEX CONCURRENTLY grants_organization_api_key_owner ON @schema@.grants(tenant_id,(api_key_source#>>'{Owner,OrganizationID}')) WHERE api_key_source IS NOT NULL;`)
}

// Load returns the single step without IO.
func (s OrganizationDeletionMembershipIndexMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	return organizationDeletionIndex(ctx, s.Schema, s.Version, "oauth_organization_deletion_membership_index",
		`CREATE INDEX CONCURRENTLY session_access_memberships_organization ON @schema@.session_access_memberships(organization_id,grant_id);`)
}

func organizationDeletionIndex(ctx context.Context, schema string, version migrations.Version, name, sql string) ([]migrations.Migration, error) {
	if ctx == nil || !validSchema(schema) || version == 0 || version > migrations.Version(math.MaxInt64) {
		return nil, identity.InvalidInputError{Field: "oauth_organization_deletion_index"}
	}
	if err := identity.CallerCause(ctx); err != nil {
		return nil, err
	}
	step, err := migrations.NewMigration(version, name, migrations.TransactionModeNone, strings.ReplaceAll(sql, "@schema@", pgx.Identifier{schema}.Sanitize()), "")
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	return []migrations.Migration{step}, nil
}
