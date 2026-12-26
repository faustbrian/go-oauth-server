package oauthpostgres

import (
	"context"
	"math"
	"strings"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
	"github.com/jackc/pgx/v5"
)

// UserAnonymizeMigrationSource adds the anonymization checkpoint both user
// anonymization consumers of Schema record their progress and sole
// acknowledgement in. Install it after MigrationSource, the consent history
// and the kernel UserAnonymizeCascadeMigrationSource, before selecting a
// UserAnonymizeContributor. It only adds a table; there is no data-loss down
// migration.
type UserAnonymizeMigrationSource struct {
	Schema  string
	Version migrations.Version
}

// UserAnonymizeDeviceIndexMigrationSource adds the two device indexes the
// oauth-server consumer finds the user's device rows through: by issuance
// user and by approved grant user. Install it after the device history.
type UserAnonymizeDeviceIndexMigrationSource struct {
	Schema          string
	IssuanceVersion migrations.Version
	GrantVersion    migrations.Version
}

// UserAnonymizePairwiseIndexMigrationSource adds the two pairwise indexes the
// oauth-server/oidc consumer finds the user's subject bindings through.
// Install it after the pairwise history.
type UserAnonymizePairwiseIndexMigrationSource struct {
	Schema         string
	SubjectVersion migrations.Version
	GrantVersion   migrations.Version
}

// UserAnonymizeHintIndexMigrationSource adds the index the oauth-server/oidc
// consumer finds the ID-token hints of the user's grants through. Install it
// after the logout history.
type UserAnonymizeHintIndexMigrationSource struct {
	Schema  string
	Version migrations.Version
}

// Load returns the single step without I/O.
func (s UserAnonymizeMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	return userAnonymizeSteps(ctx, s.Schema, []userAnonymizePhase{{s.Version, "oauth_user_anonymize_checkpoint", migrations.TransactionModeDefault, userAnonymizeCheckpointSQL}})
}

// Load returns the ordered steps without I/O. Each index builds concurrently
// outside a transaction, so ordinary writers keep running.
func (s UserAnonymizeDeviceIndexMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	return userAnonymizeSteps(ctx, s.Schema, []userAnonymizePhase{
		{s.IssuanceVersion, "oauth_user_anonymize_device_issuance_index", migrations.TransactionModeNone,
			`CREATE INDEX CONCURRENTLY devices_issuance_user ON @schema@.devices(tenant_id,(details#>>'{Issuance,User}'),device_id) WHERE details ? 'Issuance'`},
		{s.GrantVersion, "oauth_user_anonymize_device_grant_index", migrations.TransactionModeNone,
			`CREATE INDEX CONCURRENTLY devices_grant_user ON @schema@.devices(tenant_id,(details#>>'{Grant,User}'),device_id) WHERE details ? 'Grant'`},
	})
}

// Load returns the ordered steps without I/O. Each index builds concurrently
// outside a transaction.
func (s UserAnonymizePairwiseIndexMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	return userAnonymizeSteps(ctx, s.Schema, []userAnonymizePhase{
		{s.SubjectVersion, "oauth_user_anonymize_subject_binding_index", migrations.TransactionModeNone,
			`CREATE INDEX CONCURRENTLY subject_bindings_user ON @schema@.subject_bindings(tenant_id,user_id,context_id,sector_host)`},
		{s.GrantVersion, "oauth_user_anonymize_grant_subject_index", migrations.TransactionModeNone,
			`CREATE INDEX CONCURRENTLY grant_subject_bindings_user ON @schema@.grant_subject_bindings(tenant_id,user_id,grant_id)`},
	})
}

// Load returns the single step without I/O. The index builds concurrently
// outside a transaction.
func (s UserAnonymizeHintIndexMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	return userAnonymizeSteps(ctx, s.Schema, []userAnonymizePhase{{s.Version, "oauth_user_anonymize_hint_index", migrations.TransactionModeNone,
		`CREATE INDEX CONCURRENTLY issued_id_token_hints_grant ON @schema@.issued_id_token_hints(grant_id,digest)`}})
}

type userAnonymizePhase struct {
	version migrations.Version
	name    string
	mode    migrations.TransactionMode
	sql     string
}

// userAnonymizeSteps validates strictly increasing allocations and binds the
// schema. A failed concurrent build may leave an invalid index and a dirty
// migration: inspect and recover through the migration owner, never by IF NOT
// EXISTS adoption.
func userAnonymizeSteps(ctx context.Context, schema string, phases []userAnonymizePhase) ([]migrations.Migration, error) {
	invalid := identity.InvalidInputError{Field: "oauth_user_anonymize_migrations"}
	if ctx == nil || !validSchema(schema) {
		return nil, invalid
	}
	for i, phase := range phases {
		if phase.version == 0 || phase.version > migrations.Version(math.MaxInt64) || i > 0 && phase.version <= phases[i-1].version {
			return nil, invalid
		}
	}
	if err := identity.CallerCause(ctx); err != nil {
		return nil, err
	}
	quoted := pgx.Identifier{schema}.Sanitize()
	result := make([]migrations.Migration, 0, len(phases))
	for _, phase := range phases {
		step, err := migrations.NewMigration(phase.version, phase.name, phase.mode, strings.ReplaceAll(phase.sql, "@schema@", quoted), "")
		if err != nil {
			return nil, identity.UnavailableError{}
		}
		result = append(result, step)
	}
	return result, nil
}

// userAnonymizeCheckpointSQL keys one row per cascade generation and consumer.
// The kernel owns the cascade and consumer rows it references.
const userAnonymizeCheckpointSQL = `SET LOCAL lock_timeout='5s';
CREATE TABLE @schema@.user_anonymizations (
 tenant_id @schema@.scope_id NOT NULL,
 user_id @schema@.scope_id NOT NULL,
 cascade_id text COLLATE "C" NOT NULL,
 generation @schema@.version NOT NULL,
 consumer_id text COLLATE "C" NOT NULL CHECK(consumer_id IN ('oauth-server','oauth-server/oidc')),
 manifest_version text COLLATE "C" NOT NULL CHECK(manifest_version='identity-lifecycle-consumers-v1'),
 command_id @schema@.scope_id NOT NULL,
 privacy_epoch @schema@.version NOT NULL,
 present boolean NOT NULL,
 erased numeric NOT NULL DEFAULT 0 CHECK(erased>=0 AND erased<18446744073709551615 AND scale(erased)=0),
 state text COLLATE "C" NOT NULL CHECK(state IN ('pending','applied','not-applicable')),
 occurred_at timestamptz CHECK(isfinite(occurred_at)),
 key_version bigint CHECK(key_version BETWEEN 1 AND 4294967295),
 acknowledgement bytea CHECK(octet_length(acknowledgement) BETWEEN 1 AND 1024),
 PRIMARY KEY(tenant_id,cascade_id,generation,consumer_id),
 UNIQUE(tenant_id,user_id,privacy_epoch,consumer_id),
 FOREIGN KEY(tenant_id,cascade_id,generation,consumer_id) REFERENCES identity.user_anonymize_consumers(tenant_id,cascade_id,generation,consumer_id),
 CHECK((state='pending' AND occurred_at IS NULL AND key_version IS NULL AND acknowledgement IS NULL) OR
 (state IN ('applied','not-applicable') AND occurred_at IS NOT NULL AND key_version IS NOT NULL AND acknowledgement IS NOT NULL)),
 CHECK(state<>'not-applicable' OR (NOT present AND erased=0)),
 CHECK(state<>'applied' OR present),
 CHECK(present OR erased=0)
);
CREATE FUNCTION @schema@.keep_user_anonymization() RETURNS trigger
LANGUAGE plpgsql SECURITY INVOKER SET search_path=pg_catalog AS $guard$
BEGIN
 IF TG_OP='DELETE' OR OLD.acknowledgement IS NOT NULL THEN
  RAISE EXCEPTION 'oauth anonymization checkpoint is immutable' USING ERRCODE='23514';
 END IF;
 IF NEW.erased<OLD.erased OR
    (to_jsonb(NEW)-ARRAY['erased','state','occurred_at','key_version','acknowledgement']) IS DISTINCT FROM
    (to_jsonb(OLD)-ARRAY['erased','state','occurred_at','key_version','acknowledgement']) THEN
  RAISE EXCEPTION 'oauth anonymization binding is immutable' USING ERRCODE='23514';
 END IF;
 RETURN NEW;
END;
$guard$;
CREATE TRIGGER user_anonymization_guard BEFORE UPDATE OR DELETE
 ON @schema@.user_anonymizations FOR EACH ROW
 EXECUTE FUNCTION @schema@.keep_user_anonymization();`
