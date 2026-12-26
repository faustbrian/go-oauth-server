package oauthpostgres

import (
	"context"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"math"
	"strconv"
	"strings"
	"time"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	database "github.com/faustbrian/go-postgres"
	"github.com/jackc/pgx/v5"
)

// The user anonymization consumers of this OAuth server schema, by their
// frozen IDs in the identity_anonymize manifest (LIFECYCLE_CONSUMERS.md).
const (
	// UserAnonymizeOAuthServerConsumerID revokes the user's grants, tokens,
	// consents and live device authorizations and strips the request and
	// subject from every token payload of the user.
	UserAnonymizeOAuthServerConsumerID = "oauth-server"
	// UserAnonymizeOIDCConsumerID deletes the user's pairwise subjects, issued
	// ID-token hints and userinfo bearer locators.
	UserAnonymizeOIDCConsumerID = "oauth-server/oidc"
)

// ErrUserAnonymizeCheckpointAbsent means no completed checkpoint is retained
// for the exact scope; it proves neither absence nor erased data.
var ErrUserAnonymizeCheckpointAbsent = errors.New("oauthpostgres: anonymization checkpoint absent")

// ErrUserAnonymizeOutcomeUnknown requires Status or an exact retry before the
// attempted batch is treated as committed or rolled back.
var ErrUserAnonymizeOutcomeUnknown = errors.New("oauthpostgres: anonymization outcome unknown")

// UserAnonymizeState is this consumer's result, not account closure.
type UserAnonymizeState string

const (
	// UserAnonymizeApplied carries the original durable checkpoint.
	UserAnonymizeApplied UserAnonymizeState = "applied"
	// UserAnonymizeNotApplicable proves the installed storage held no row of
	// the target when erasure was admitted.
	UserAnonymizeNotApplicable UserAnonymizeState = "not-applicable"
	// UserAnonymizePending retains a hold or unfinished erasure batches.
	UserAnonymizePending UserAnonymizeState = "pending"
	// UserAnonymizeOutcomeUnknown never carries an acknowledgement.
	UserAnonymizeOutcomeUnknown UserAnonymizeState = "outcome-unknown"
)

// UserAnonymizeResult exposes evidence only after a known commit. Held is
// meaningful only for pending results.
type UserAnonymizeResult struct {
	State           UserAnonymizeState
	Held            bool
	Acknowledgement identity.LifecycleAcknowledgementV1
}

// Format withholds the acknowledgement.
func (UserAnonymizeResult) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("oauthpostgres.UserAnonymizeResult(redacted)"))
}

// UserAnonymizeConfig is trusted composition input. Consumer is one of the two
// consumer IDs. Schema is the OAuth schema holding the checkpoint, and with
// RetainedSchemas lists every composed user-bearing OAuth schema, such as a
// retained user API-key exchange history beside the OIDC schema: each is
// swept and one combined acknowledgement is recorded. The frozen
// manifest must select this exact contract and retention revision. Keep
// original evidence keys while their checkpoints remain readable.
// MaximumDuration is 1ms..5s.
type UserAnonymizeConfig struct {
	Schema                 string
	RetainedSchemas        []string
	Consumer               string
	MaximumDuration        time.Duration
	ConsumerContract       kernel.StatusConsumerContract
	RetentionPolicyVersion uint64
	CurrentKeyVersion      uint32
	RetainedKeys           map[uint32]identity.LifecycleAcknowledgementEvidenceKey
}

// Format withholds evidence keys.
func (UserAnonymizeConfig) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("oauthpostgres.UserAnonymizeConfig(redacted)"))
}

// UserAnonymizeContributor erases one anonymization target's state of one
// consumer on the same primary as the identity kernel. It owns no background
// work or resources; the native identity admission lock serializes each
// subject.
//
// Erasure follows the W2 set recorded for these consumers. oauth-server
// revokes every active grant, token and consent of the user, cancels the
// user's pending and approved device authorizations, strips the
// authorization request, subject and account selection from every token
// payload of the user's grants and the issuance and grant provenance from the
// user's device rows. Grant user and session IDs stay as pseudonymous
// directory IDs, and every digest, version and command stays as replay
// evidence. oauth-server/oidc deletes the user's pairwise subject bindings,
// the ID-token hints of the user's grants and the userinfo locators of their
// tokens.
//
// What is erased is decided from installed storage, never from selected
// features: a deselected feature's rows are still erased. The grants,
// artifacts tables of every swept schema and the checkpoint table of the
// first must be installed, else the consumer is unavailable; every other
// table is erased when installed. Consents are revoked under the
// consent-withdrawal history and deleted without it, when nothing
// references them. Every composed user-bearing schema is swept and one
// combined acknowledgement is recorded per consumer.
type UserAnonymizeContributor struct {
	pool              *database.Pool
	schema            string
	sweep             []string
	consumer          string
	maximumDuration   time.Duration
	selection         kernel.UserAnonymizeConsumerSelection
	currentKeyVersion uint32
	keys              map[uint32]identity.LifecycleAcknowledgementEvidenceKey
	commit            func(context.Context, pgx.Tx) error
}

// NewUserAnonymizeContributor copies the immutable contract and key selection
// without I/O. Install UserAnonymizeMigrationSource, and the index sources of
// the installed optional storage, after the kernel anonymization-cascade
// schema before enabling it.
func NewUserAnonymizeContributor(pool *database.Pool, config UserAnonymizeConfig) (*UserAnonymizeContributor, error) {
	invalid := identity.InvalidInputError{Field: "oauth_user_anonymize"}
	sweep := []string{config.Schema}
	for _, retained := range config.RetainedSchemas {
		for _, seen := range sweep {
			if retained == seen {
				return nil, invalid
			}
		}
		sweep = append(sweep, retained)
	}
	for _, name := range sweep {
		if !validSchema(name) {
			return nil, invalid
		}
	}
	if pool == nil || pool.Raw() == nil || len(sweep) > 8 ||
		config.Consumer != UserAnonymizeOAuthServerConsumerID && config.Consumer != UserAnonymizeOIDCConsumerID ||
		config.MaximumDuration < time.Millisecond || config.MaximumDuration > 5*time.Second ||
		config.ConsumerContract.Version == 0 || config.ConsumerContract.Fingerprint == ([32]byte{}) || config.RetentionPolicyVersion == 0 ||
		config.CurrentKeyVersion == 0 || len(config.RetainedKeys) == 0 || len(config.RetainedKeys) > 64 {
		return nil, invalid
	}
	keys := make(map[uint32]identity.LifecycleAcknowledgementEvidenceKey, len(config.RetainedKeys))
	for version, key := range config.RetainedKeys {
		if version == 0 || key == (identity.LifecycleAcknowledgementEvidenceKey{}) {
			return nil, invalid
		}
		// A sealed inert sample proves the map key is the key's real version
		// without exposing key material.
		sample, err := identity.SealLifecycleAcknowledgementV1(identity.LifecycleAcknowledgementSpecV1{
			CascadeID: "AQEBAQEBAQEBAQEBAQEBAQ", Generation: 1, ConsumerID: config.Consumer, ContractVersion: 1,
			EventProfile: identity.LifecycleEventCanonicalEnvelopeV1, EventID: "AgICAgICAgICAgICAgICAg", EventSchemaMajor: 1,
			Status: identity.LifecycleAcknowledgementPending, LimitationCode: identity.LifecycleLimitationDependencyUnavailable,
		}, key)
		if err != nil || sample.Record().EvidenceKeyVersion != version {
			return nil, invalid
		}
		keys[version] = key
	}
	if _, ok := keys[config.CurrentKeyVersion]; !ok {
		return nil, invalid
	}
	return &UserAnonymizeContributor{pool: pool, schema: pgx.Identifier{config.Schema}.Sanitize(), sweep: sweep, consumer: config.Consumer,
		maximumDuration:   config.MaximumDuration,
		selection:         kernel.UserAnonymizeConsumerSelection{ID: config.Consumer, Contract: config.ConsumerContract, RetentionPolicyVersion: config.RetentionPolicyVersion},
		currentKeyVersion: config.CurrentKeyVersion, keys: keys,
		commit: func(ctx context.Context, tx pgx.Tx) error { return tx.Commit(ctx) }}, nil
}

// Contribute erases at most limit (1..1024) of the admitted target's rows of
// this consumer. Every call locks the actual pending native admission and
// current lawful hold. Partial work commits only progress; the final batch and
// the sole acknowledgement commit in the same transaction. Exact retries
// return the original authenticated evidence. An unknown commit discloses no
// acknowledgement and requires reconciliation.
func (s *UserAnonymizeContributor) Contribute(ctx context.Context, scope kernel.UserAnonymizeCascadeScope, limit int) (UserAnonymizeResult, error) {
	var zero UserAnonymizeResult
	if s == nil || s.pool == nil || !validUserAnonymizeScope(ctx, scope) || limit < 1 || limit > 1024 {
		return zero, identity.InvalidInputError{Field: "oauth_user_anonymize_scope"}
	}
	call, cancel := context.WithTimeout(ctx, s.maximumDuration)
	defer cancel()
	tx, err := s.pool.Raw().BeginTx(call, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		return zero, userAnonymizeFailure(call)
	}
	defer func() {
		//glippy:ignore context/no-background -- bounded rollback must release this owned transaction after caller cancellation
		release, stop := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
		defer stop()
		_ = tx.Rollback(release)
	}()
	result, err := s.stage(call, tx, scope, limit)
	if err != nil {
		return zero, err
	}
	if result.Held {
		return result, nil
	}
	if err := s.commit(call, tx); err != nil || call.Err() != nil {
		return UserAnonymizeResult{State: UserAnonymizeOutcomeUnknown}, ErrUserAnonymizeOutcomeUnknown
	}
	return result, nil
}

func validUserAnonymizeScope(ctx context.Context, scope kernel.UserAnonymizeCascadeScope) bool {
	user := identity.User{TenantID: scope.TenantID, ID: scope.UserID, Status: identity.StatusActive, Version: 1}
	_, err := identity.ParseCascadeID(string(scope.CascadeID))
	return ctx != nil && scope.Generation != 0 && err == nil && user.Validate(scope.TenantID) == nil
}

func (s *UserAnonymizeContributor) stage(ctx context.Context, tx pgx.Tx, scope kernel.UserAnonymizeCascadeScope, limit int) (UserAnonymizeResult, error) {
	var zero UserAnonymizeResult
	admission, err := kernel.LockUserAnonymizeConsumerAdmission(ctx, tx, scope, s.selection)
	if err != nil {
		return zero, err
	}
	if admission.Held {
		return UserAnonymizeResult{State: UserAnonymizePending, Held: true}, nil
	}
	prior, err := s.read(ctx, tx, scope)
	if err == nil {
		return completedUserAnonymizeResult(prior), nil
	}
	if !errors.Is(err, ErrUserAnonymizeCheckpointAbsent) {
		return zero, err
	}
	plan, err := s.plan(ctx, tx)
	if err != nil {
		return zero, err
	}
	progress, err := s.lockProgress(ctx, tx, scope, admission, plan)
	if err != nil {
		return zero, err
	}
	changed, err := plan.erase(ctx, tx, scope, string(admission.CommandID), limit)
	if err != nil {
		return zero, err
	}
	if changed != 0 {
		tag, err := tx.Exec(ctx, s.sql(advanceUserAnonymizeSQL), string(scope.TenantID), string(scope.CascadeID), strconv.FormatUint(scope.Generation, 10),
			s.consumer, strconv.FormatUint(progress.erased, 10), strconv.FormatInt(changed, 10))
		if err != nil || tag.RowsAffected() != 1 {
			return zero, userAnonymizeFailure(ctx)
		}
		progress.erased += uint64(changed) // #nosec G115 -- erase bounds changed to 1..limit (at most 1024).
	}
	var remaining bool
	if err := tx.QueryRow(ctx, plan.remaining, string(scope.TenantID), string(scope.UserID)).Scan(&remaining); err != nil {
		return zero, userAnonymizeFailure(ctx)
	}
	if remaining {
		return UserAnonymizeResult{State: UserAnonymizePending}, nil
	}
	if progress.erased != 0 && !progress.present {
		// Erasure of rows that were absent at admission is not a proven
		// checkpoint.
		return zero, identity.UnavailableError{}
	}
	return s.complete(ctx, tx, scope, admission, progress)
}

// sql binds this contributor's schema into a statement template.
func (s *UserAnonymizeContributor) sql(template string) string {
	return strings.ReplaceAll(template, "@schema@", s.schema)
}

// userAnonymizeStep is one bounded erasure statement of an installed table:
// $1 tenant, $2 user, $3 limit, and $4 the admission command where used.
type userAnonymizeStep struct {
	erase   string
	live    string
	command bool
}

// userAnonymizePlan is the erasure of the storage installed now.
type userAnonymizePlan struct {
	steps     []userAnonymizeStep
	present   string
	remaining string
}

// plan reads which storage is installed in this transaction in every swept
// schema and builds the erasure of exactly that storage, schema by schema.
func (s *UserAnonymizeContributor) plan(ctx context.Context, tx pgx.Tx) (userAnonymizePlan, error) {
	var steps []userAnonymizeStep
	var owned []string
	for _, name := range s.sweep {
		schemaSteps, schemaOwned, err := s.planSchema(ctx, tx, name)
		if err != nil {
			return userAnonymizePlan{}, err
		}
		steps, owned = append(steps, schemaSteps...), append(owned, schemaOwned...)
	}
	live := make([]string, 0, len(steps))
	for _, step := range steps {
		live = append(live, "EXISTS("+step.live+")")
	}
	if len(live) == 0 {
		live = append(live, userAnonymizeNothing)
	}
	present := make([]string, 0, len(owned))
	for _, query := range owned {
		present = append(present, "EXISTS("+query+")")
	}
	if len(present) == 0 {
		present = append(present, userAnonymizeNothing)
	}
	return userAnonymizePlan{steps: steps, present: "SELECT " + strings.Join(present, " OR "), remaining: "SELECT " + strings.Join(live, " OR ")}, nil
}

// planSchema plans one schema. Its grants and artifacts tables are required,
// and the checkpoint table too in the checkpoint schema; every other table is
// erased when installed.
func (s *UserAnonymizeContributor) planSchema(ctx context.Context, tx pgx.Tx, name string) ([]userAnonymizeStep, []string, error) {
	var base, checkpoint, consents, withdrawal, devices, pairwise, hints, locators bool
	if err := tx.QueryRow(ctx, userAnonymizeStorageSQL, name).Scan(&base, &checkpoint, &consents, &withdrawal, &devices, &pairwise, &hints, &locators); err != nil {
		return nil, nil, userAnonymizeFailure(ctx)
	}
	if !base || name == s.sweep[0] && !checkpoint {
		return nil, nil, identity.UnavailableError{}
	}
	quoted := pgx.Identifier{name}.Sanitize()
	sql := func(template string) string { return strings.ReplaceAll(template, "@schema@", quoted) }
	var steps []userAnonymizeStep
	var owned []string
	if s.consumer == UserAnonymizeOAuthServerConsumerID {
		steps = append(steps,
			userAnonymizeStep{erase: sql(eraseUserAnonymizeArtifactsSQL), live: sql(liveUserAnonymizeArtifactsSQL)},
			userAnonymizeStep{erase: sql(eraseUserAnonymizeGrantsSQL), live: sql(liveUserAnonymizeGrantsSQL)})
		owned = append(owned, sql(ownedUserAnonymizeGrantsSQL))
		// With the consent-withdrawal history, grants and effects reference
		// consents, which are revoked. Without it nothing references them,
		// and the user's consent rows are deleted.
		switch {
		case withdrawal:
			steps = append(steps, userAnonymizeStep{erase: sql(eraseUserAnonymizeConsentsSQL), live: sql(liveUserAnonymizeConsentsSQL), command: true})
			owned = append(owned, sql(ownedUserAnonymizeConsentsSQL))
		case consents:
			steps = append(steps, userAnonymizeStep{erase: sql(deleteUserAnonymizeConsentsSQL), live: sql(ownedUserAnonymizeConsentsSQL)})
			owned = append(owned, sql(ownedUserAnonymizeConsentsSQL))
		}
		if devices {
			steps = append(steps, userAnonymizeStep{erase: sql(eraseUserAnonymizeDevicesSQL), live: sql(liveUserAnonymizeDevicesSQL), command: true})
			owned = append(owned, sql(liveUserAnonymizeDevicesSQL))
		}
		return steps, owned, nil
	}
	if pairwise {
		steps = append(steps,
			userAnonymizeStep{erase: sql(eraseUserAnonymizeGrantSubjectsSQL), live: sql(liveUserAnonymizeGrantSubjectsSQL)},
			userAnonymizeStep{erase: sql(eraseUserAnonymizeSubjectsSQL), live: sql(liveUserAnonymizeSubjectsSQL)})
	}
	if hints {
		steps = append(steps, userAnonymizeStep{erase: sql(eraseUserAnonymizeHintsSQL), live: sql(liveUserAnonymizeHintsSQL)})
	}
	if locators {
		steps = append(steps, userAnonymizeStep{erase: sql(eraseUserAnonymizeLocatorsSQL), live: sql(liveUserAnonymizeLocatorsSQL)})
	}
	for _, step := range steps {
		owned = append(owned, step.live)
	}
	return steps, owned, nil
}

// userAnonymizeNothing is the false predicate of storage holding no table of
// this consumer; it still binds the tenant and user parameters.
const userAnonymizeNothing = `($1::text IS NULL AND $2::text IS NULL)`

// erase runs the steps in order, each in canonical key order, never more than
// limit rows in total.
func (p userAnonymizePlan) erase(ctx context.Context, tx pgx.Tx, scope kernel.UserAnonymizeCascadeScope, command string, limit int) (int64, error) {
	var total int64
	for _, step := range p.steps {
		remaining := int64(limit) - total
		if remaining == 0 {
			break
		}
		args := []any{string(scope.TenantID), string(scope.UserID), remaining}
		if step.command {
			args = append(args, command)
		}
		tag, err := tx.Exec(ctx, step.erase, args...)
		if err != nil || tag.RowsAffected() < 0 || tag.RowsAffected() > remaining {
			return 0, userAnonymizeFailure(ctx)
		}
		total += tag.RowsAffected()
	}
	return total, nil
}

type userAnonymizeProgress struct {
	erased  uint64
	present bool
}

func (s *UserAnonymizeContributor) lockProgress(ctx context.Context, tx pgx.Tx, scope kernel.UserAnonymizeCascadeScope, admission kernel.UserAnonymizeConsumerAdmission, plan userAnonymizePlan) (userAnonymizeProgress, error) {
	var progress userAnonymizeProgress
	var erased string
	err := tx.QueryRow(ctx, s.sql(lockUserAnonymizeProgressSQL), string(scope.TenantID), string(scope.CascadeID), strconv.FormatUint(scope.Generation, 10), s.consumer,
		string(scope.UserID), string(admission.CommandID), admission.ManifestVersion, strconv.FormatUint(admission.PrivacyEpoch, 10)).Scan(&erased, &progress.present)
	if err == nil {
		progress.erased, err = strconv.ParseUint(erased, 10, 64)
		if err != nil || progress.erased == math.MaxUint64 || (!progress.present && progress.erased != 0) {
			return userAnonymizeProgress{}, identity.UnavailableError{}
		}
		return progress, nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return progress, userAnonymizeFailure(ctx)
	}
	if err := tx.QueryRow(ctx, plan.present, string(scope.TenantID), string(scope.UserID)).Scan(&progress.present); err != nil {
		return progress, userAnonymizeFailure(ctx)
	}
	if _, err := tx.Exec(ctx, s.sql(insertUserAnonymizeProgressSQL), string(scope.TenantID), string(scope.UserID), string(scope.CascadeID), strconv.FormatUint(scope.Generation, 10),
		s.consumer, admission.ManifestVersion, string(admission.CommandID), strconv.FormatUint(admission.PrivacyEpoch, 10), progress.present); err != nil {
		return userAnonymizeProgress{}, userAnonymizeFailure(ctx)
	}
	return progress, nil
}

func (s *UserAnonymizeContributor) complete(ctx context.Context, tx pgx.Tx, scope kernel.UserAnonymizeCascadeScope, admission kernel.UserAnonymizeConsumerAdmission, progress userAnonymizeProgress) (UserAnonymizeResult, error) {
	var zero UserAnonymizeResult
	var now time.Time
	if err := tx.QueryRow(ctx, `SELECT pg_catalog.clock_timestamp()`).Scan(&now); err != nil {
		return zero, userAnonymizeFailure(ctx)
	}
	now = now.Truncate(time.Microsecond)
	status := identity.LifecycleAcknowledgementApplied
	if !progress.present {
		status = identity.LifecycleAcknowledgementNotApplicable
	}
	checkpoint := progress.erased + 1
	ack, err := identity.SealLifecycleAcknowledgementV1(identity.LifecycleAcknowledgementSpecV1{
		CascadeID: scope.CascadeID, Generation: scope.Generation, ConsumerID: s.consumer, ContractVersion: s.selection.Contract.Version,
		EventProfile: identity.LifecycleEventKernelLifecycleSHA256V1, EventID: admission.EventID, EventSchemaMajor: admission.EventSchemaVersion,
		CheckpointVersion: checkpoint, MutationVersion: checkpoint, Status: status, OccurredAtMicroseconds: now.UnixMicro(),
	}, s.keys[s.currentKeyVersion])
	if err != nil || ack.Record().EvidenceKeyVersion != s.currentKeyVersion || now.IsZero() {
		return zero, identity.UnavailableError{}
	}
	wire, err := ack.MarshalBinary()
	if err != nil {
		return zero, identity.UnavailableError{}
	}
	tag, err := tx.Exec(ctx, s.sql(completeUserAnonymizeSQL), string(scope.TenantID), string(scope.CascadeID), strconv.FormatUint(scope.Generation, 10), s.consumer,
		string(status), now.UTC(), int64(s.currentKeyVersion), wire)
	if err != nil || tag.RowsAffected() != 1 || ctx.Err() != nil {
		return zero, userAnonymizeFailure(ctx)
	}
	return completedUserAnonymizeResult(ack), nil
}

func completedUserAnonymizeResult(ack identity.LifecycleAcknowledgementV1) UserAnonymizeResult {
	return UserAnonymizeResult{State: UserAnonymizeState(ack.Record().Status), Acknowledgement: ack}
}

// Status authenticates completed historical evidence against its original
// retained key and frozen native admission. It performs no mutation and grants
// no current authority; held or partial work has no usable checkpoint.
func (s *UserAnonymizeContributor) Status(ctx context.Context, scope kernel.UserAnonymizeCascadeScope) (identity.LifecycleAcknowledgementV1, error) {
	if s == nil || s.pool == nil || !validUserAnonymizeScope(ctx, scope) {
		return identity.LifecycleAcknowledgementV1{}, identity.InvalidInputError{Field: "oauth_user_anonymize_scope"}
	}
	call, cancel := context.WithTimeout(ctx, s.maximumDuration)
	defer cancel()
	return s.read(call, s.pool.Raw(), scope)
}

// ReadUserAnonymizeCompletion authenticates the retained checkpoint for the
// exact original scope inside the caller's transaction. The trusted identity
// owner must use the same primary, hold the original pending admission lock
// and own the transaction's complete lifetime; this method never begins,
// commits, rolls back or retains it. An absent checkpoint is wrapped in
// kernel.ErrUserAnonymizeCompletionPending so callers retry; it proves neither
// absent nor erased data.
func (s *UserAnonymizeContributor) ReadUserAnonymizeCompletion(ctx context.Context, tx pgx.Tx, scope kernel.UserAnonymizeCascadeScope) (identity.LifecycleAcknowledgementV1, error) {
	if s == nil || s.pool == nil || tx == nil || !validUserAnonymizeScope(ctx, scope) {
		return identity.LifecycleAcknowledgementV1{}, identity.InvalidInputError{Field: "oauth_user_anonymize_scope"}
	}
	call, cancel := context.WithTimeout(ctx, s.maximumDuration)
	defer cancel()
	if err := call.Err(); err != nil {
		return identity.LifecycleAcknowledgementV1{}, err
	}
	ack, err := s.read(call, tx, scope)
	if errors.Is(err, ErrUserAnonymizeCheckpointAbsent) {
		return ack, fmt.Errorf("%w: %w", kernel.ErrUserAnonymizeCompletionPending, err)
	}
	return ack, err
}

type userAnonymizeReader interface {
	QueryRow(context.Context, string, ...any) pgx.Row
}

func (s *UserAnonymizeContributor) read(ctx context.Context, reader userAnonymizeReader, scope kernel.UserAnonymizeCascadeScope) (identity.LifecycleAcknowledgementV1, error) {
	var zero identity.LifecycleAcknowledgementV1
	var wire, contractFingerprint, commandKey []byte
	var commandID, manifest, status, erased, event string
	var keyVersion, contractVersion int64
	var eventSchema uint16
	var occurred time.Time
	var present bool
	err := reader.QueryRow(ctx, s.sql(readUserAnonymizeCheckpointSQL), string(scope.TenantID), string(scope.CascadeID), strconv.FormatUint(scope.Generation, 10),
		string(scope.UserID), strconv.FormatUint(s.selection.RetentionPolicyVersion, 10), s.consumer).Scan(
		&wire, &occurred, &keyVersion, &status, &erased, &present, &commandID, &manifest, &commandKey, &event, &eventSchema, &contractVersion, &contractFingerprint)
	if ctx.Err() != nil {
		return zero, ctx.Err()
	}
	if errors.Is(err, pgx.ErrNoRows) {
		return zero, ErrUserAnonymizeCheckpointAbsent
	}
	if err != nil {
		return zero, identity.UnavailableError{}
	}
	count, countErr := strconv.ParseUint(erased, 10, 64)
	command, commandErr := identity.ParseCommandID(commandID)
	if countErr != nil || count == math.MaxUint64 || (!present && count != 0) || commandErr != nil ||
		string(command) != base64.RawURLEncoding.EncodeToString(commandKey) || manifest != "identity-lifecycle-consumers-v1" ||
		keyVersion <= 0 || keyVersion > math.MaxUint32 || contractVersion != int64(s.selection.Contract.Version) ||
		subtle.ConstantTimeCompare(contractFingerprint, s.selection.Contract.Fingerprint[:]) != 1 || eventSchema != 1 || occurred.IsZero() || occurred.Nanosecond()%1000 != 0 {
		return zero, identity.UnavailableError{}
	}
	key, retained := s.keys[uint32(keyVersion)]
	if !retained {
		return zero, identity.UnavailableError{}
	}
	ack, err := identity.ParseLifecycleAcknowledgementV1(wire, key)
	if err != nil {
		return zero, identity.UnavailableError{}
	}
	want := identity.LifecycleAcknowledgementApplied
	if !present {
		want = identity.LifecycleAcknowledgementNotApplicable
	}
	r := ack.Record()
	if r.CascadeID != scope.CascadeID || r.Generation != scope.Generation || r.ConsumerID != s.consumer || r.ContractVersion != s.selection.Contract.Version ||
		r.EventProfile != identity.LifecycleEventKernelLifecycleSHA256V1 || r.EventID != event || r.EventSchemaMajor != eventSchema || r.EventSchemaMinor != 0 ||
		r.CheckpointVersion != count+1 || r.MutationVersion != count+1 || r.Status != want || status != string(want) || r.LimitationCode != "" ||
		r.EvidenceKeyVersion != uint32(keyVersion) || r.OccurredAtMicroseconds != occurred.UnixMicro() {
		return zero, identity.UnavailableError{}
	}
	return ack, nil
}

func userAnonymizeFailure(ctx context.Context) error {
	if cause := identity.CallerCause(ctx); cause != nil {
		return cause
	}
	return identity.UnavailableError{}
}

// userAnonymizeStorageSQL reports, for one schema, whether the required
// grants and artifacts tables are installed, whether the checkpoint and
// consents tables and the consent-withdrawal history are, then whether the
// device, pairwise, logout-hint and userinfo-locator tables are.
const userAnonymizeStorageSQL = `SELECT pg_catalog.to_regclass(pg_catalog.quote_ident($1)||'.grants') IS NOT NULL
 AND pg_catalog.to_regclass(pg_catalog.quote_ident($1)||'.artifacts') IS NOT NULL,
 pg_catalog.to_regclass(pg_catalog.quote_ident($1)||'.user_anonymizations') IS NOT NULL,
 pg_catalog.to_regclass(pg_catalog.quote_ident($1)||'.consents') IS NOT NULL,
 EXISTS(SELECT 1 FROM pg_catalog.pg_attribute a WHERE a.attrelid=pg_catalog.to_regclass(pg_catalog.quote_ident($1)||'.consents') AND a.attname='revoked_command' AND a.attnum>0 AND NOT a.attisdropped),
 pg_catalog.to_regclass(pg_catalog.quote_ident($1)||'.devices') IS NOT NULL,
 pg_catalog.to_regclass(pg_catalog.quote_ident($1)||'.grant_subject_bindings') IS NOT NULL AND pg_catalog.to_regclass(pg_catalog.quote_ident($1)||'.subject_bindings') IS NOT NULL,
 pg_catalog.to_regclass(pg_catalog.quote_ident($1)||'.issued_id_token_hints') IS NOT NULL,
 pg_catalog.to_regclass(pg_catalog.quote_ident($1)||'.userinfo_bearer_locators') IS NOT NULL`

// userAnonymizeStrippedPayload lists the token payload members that name the
// user or carry their authorization request: the request with its login
// hint, redirect and state, the subject and the selected account.
const userAnonymizeStrippedPayload = `ARRAY['Request','Subject','AccountSelection']`

const liveUserAnonymizeArtifactsSQL = `SELECT a.artifact_id FROM @schema@.artifacts a JOIN @schema@.grants g ON g.grant_id=a.grant_id
 WHERE g.tenant_id=$1 AND g.user_id=$2 AND (a.state='active' OR a.payload ?| ` + userAnonymizeStrippedPayload + `)`

const eraseUserAnonymizeArtifactsSQL = `UPDATE @schema@.artifacts SET state=CASE WHEN state='active' THEN 'revoked' ELSE state END,
 payload=payload-` + userAnonymizeStrippedPayload + `
 WHERE artifact_id IN (` + liveUserAnonymizeArtifactsSQL + ` ORDER BY a.artifact_id LIMIT $3 FOR UPDATE OF a)`

const ownedUserAnonymizeGrantsSQL = `SELECT 1 FROM @schema@.grants g WHERE g.tenant_id=$1 AND g.user_id=$2`

const liveUserAnonymizeGrantsSQL = `SELECT g.grant_id FROM @schema@.grants g WHERE g.tenant_id=$1 AND g.user_id=$2 AND g.state='active'`

const eraseUserAnonymizeGrantsSQL = `UPDATE @schema@.grants SET state='revoked',version=version+1
 WHERE grant_id IN (` + liveUserAnonymizeGrantsSQL + ` ORDER BY g.grant_id LIMIT $3 FOR UPDATE)`

const ownedUserAnonymizeConsentsSQL = `SELECT 1 FROM @schema@.consents c WHERE c.tenant_id=$1 AND c.user_id=$2`

const deleteUserAnonymizeConsentsSQL = `DELETE FROM @schema@.consents
 WHERE (tenant_id,user_id,client_id) IN (SELECT c.tenant_id,c.user_id,c.client_id FROM @schema@.consents c WHERE c.tenant_id=$1 AND c.user_id=$2
 ORDER BY c.client_id LIMIT $3 FOR UPDATE)`

const liveUserAnonymizeConsentsSQL = `SELECT c.consent_id FROM @schema@.consents c WHERE c.tenant_id=$1 AND c.user_id=$2 AND c.state='active'`

const eraseUserAnonymizeConsentsSQL = `UPDATE @schema@.consents SET state='revoked',version=version+1,generation=generation+1,revoked_command=$4,revoked_at=pg_catalog.clock_timestamp()
 WHERE consent_id IN (` + liveUserAnonymizeConsentsSQL + ` ORDER BY c.consent_id LIMIT $3 FOR UPDATE)`

// A device row names the user through its issuance provenance or its approved
// grant; erasure removes both, so an erased row no longer matches.
const liveUserAnonymizeDevicesSQL = `SELECT d.device_id FROM @schema@.devices d WHERE d.tenant_id=$1
 AND ((d.details ? 'Issuance' AND d.details#>>'{Issuance,User}'=$2) OR (d.details ? 'Grant' AND d.details#>>'{Grant,User}'=$2))`

const eraseUserAnonymizeDevicesSQL = `UPDATE @schema@.devices SET state=CASE WHEN state IN('pending','approved') THEN 'cancelled' ELSE state END,
 version=version+1,last_command=$4,details=details-'Issuance'-'Grant'
 WHERE device_id IN (` + liveUserAnonymizeDevicesSQL + ` ORDER BY d.device_id LIMIT $3 FOR UPDATE)`

const liveUserAnonymizeGrantSubjectsSQL = `SELECT b.grant_id FROM @schema@.grant_subject_bindings b WHERE b.tenant_id=$1 AND b.user_id=$2`

const eraseUserAnonymizeGrantSubjectsSQL = `DELETE FROM @schema@.grant_subject_bindings
 WHERE grant_id IN (` + liveUserAnonymizeGrantSubjectsSQL + ` ORDER BY b.grant_id LIMIT $3 FOR UPDATE)`

const liveUserAnonymizeSubjectsSQL = `SELECT b.context_id,b.tenant_id,b.sector_host,b.user_id FROM @schema@.subject_bindings b WHERE b.tenant_id=$1 AND b.user_id=$2`

const eraseUserAnonymizeSubjectsSQL = `DELETE FROM @schema@.subject_bindings
 WHERE (context_id,tenant_id,sector_host,user_id) IN (` + liveUserAnonymizeSubjectsSQL + ` ORDER BY b.context_id,b.sector_host LIMIT $3 FOR UPDATE)`

const liveUserAnonymizeHintsSQL = `SELECT h.digest FROM @schema@.issued_id_token_hints h JOIN @schema@.grants g ON g.grant_id=h.grant_id WHERE g.tenant_id=$1 AND g.user_id=$2`

const eraseUserAnonymizeHintsSQL = `DELETE FROM @schema@.issued_id_token_hints
 WHERE digest IN (` + liveUserAnonymizeHintsSQL + ` ORDER BY h.digest LIMIT $3 FOR UPDATE OF h)`

const liveUserAnonymizeLocatorsSQL = `SELECT l.artifact_id FROM @schema@.userinfo_bearer_locators l JOIN @schema@.artifacts a ON a.artifact_id=l.artifact_id
 JOIN @schema@.grants g ON g.grant_id=a.grant_id WHERE g.tenant_id=$1 AND g.user_id=$2`

const eraseUserAnonymizeLocatorsSQL = `DELETE FROM @schema@.userinfo_bearer_locators
 WHERE artifact_id IN (` + liveUserAnonymizeLocatorsSQL + ` ORDER BY l.artifact_id LIMIT $3 FOR UPDATE OF l)`

const lockUserAnonymizeProgressSQL = `SELECT erased::text,present FROM @schema@.user_anonymizations
 WHERE tenant_id=$1 AND cascade_id=$2 AND generation=$3::text::numeric AND consumer_id=$4 AND user_id=$5 AND command_id=$6 AND manifest_version=$7
 AND privacy_epoch=$8::text::numeric AND state='pending' FOR UPDATE`

const insertUserAnonymizeProgressSQL = `INSERT INTO @schema@.user_anonymizations(tenant_id,user_id,cascade_id,generation,consumer_id,manifest_version,command_id,privacy_epoch,present,state)
 VALUES($1,$2,$3,$4::text::numeric,$5,$6,$7,$8::text::numeric,$9,'pending')`

const advanceUserAnonymizeSQL = `UPDATE @schema@.user_anonymizations SET erased=erased+$6::text::numeric
 WHERE tenant_id=$1 AND cascade_id=$2 AND generation=$3::text::numeric AND consumer_id=$4 AND erased=$5::text::numeric AND state='pending'`

const completeUserAnonymizeSQL = `UPDATE @schema@.user_anonymizations SET state=$5,occurred_at=$6,key_version=$7,acknowledgement=$8
 WHERE tenant_id=$1 AND cascade_id=$2 AND generation=$3::text::numeric AND consumer_id=$4 AND state='pending' AND acknowledgement IS NULL`

const readUserAnonymizeCheckpointSQL = `SELECT a.acknowledgement,a.occurred_at,a.key_version,a.state,a.erased::text,a.present,a.command_id,a.manifest_version,
 c.command_key,c.trigger_event_id,c.trigger_schema_version,m.contract_version,m.contract_fingerprint
 FROM @schema@.user_anonymizations a
 JOIN identity.user_anonymize_consumers m USING(tenant_id,cascade_id,generation,consumer_id)
 JOIN identity.user_anonymize_cascades c USING(tenant_id,cascade_id,generation)
 JOIN identity.commands j ON (j.tenant_id,j.purpose,j.command_id)=(c.tenant_id,c.operation,c.command_key)
 WHERE a.tenant_id=$1 AND a.cascade_id=$2 AND a.generation=$3::text::numeric AND a.user_id=$4 AND c.user_id=a.user_id
 AND c.retention_policy_version=$5::text::numeric AND a.consumer_id=$6 AND a.acknowledgement IS NOT NULL
 AND a.manifest_version=c.manifest_version AND a.privacy_epoch=c.privacy_epoch AND j.state='committed'`
