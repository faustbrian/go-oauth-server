package devicepostgres

import (
	"context"
	"crypto/hmac"
	"encoding/binary"
	"math"
	"slices"
	"strconv"
	"time"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	oauth "github.com/faustbrian/go-oauth-server"
	postgres "github.com/faustbrian/go-oauth-server/postgres"
	"github.com/faustbrian/go-oauth-server/postgres/internal/deviceaccess"
	"github.com/jackc/pgx/v5"
)

// schema is the safely validated, quoted schema selected by construction.
// Storage borrows the admitted Work and never opens another transaction.
type storage struct{ schema string }

func scanDevice(row pgx.Row) (postgres.DeviceIssuanceEnvelope, error) {
	var r postgres.DeviceIssuanceEnvelope
	var version, tenant, lastCommand string
	var device, user, details []byte
	var seconds int64
	// Work permits only primitive destinations, not custom Scanner hooks or
	// named identity string types.
	err := row.Scan(&r.ID, &tenant, &r.ClientID, &r.LookupVersion, &device, &user, &r.State, &version, &lastCommand, &r.CreatedAt, &r.ExpiresAt, &r.NextPollAt, &seconds, &details)
	if err != nil {
		return r, err
	}
	r.Tenant, r.LastCommand = identity.TenantID(tenant), identity.CommandID(lastCommand)
	// PostgreSQL timestamptz may use the connection's location. UTC preserves
	// canonical frozen JSON commitments for otherwise equal instants.
	r.CreatedAt, r.ExpiresAt, r.NextPollAt = r.CreatedAt.UTC(), r.ExpiresAt.UTC(), r.NextPollAt.UTC()
	r.Version, err = strconv.ParseUint(version, 10, 64)
	if err != nil || r.Version == 0 || r.Version == math.MaxUint64 || len(device) != 32 || len(user) != 32 || len(details) == 0 || len(details) > 65536 || seconds < 5 || seconds > 60 {
		return postgres.DeviceIssuanceEnvelope{}, oauth.ErrUnavailable
	}
	r.Details, r.Subject, err = postgres.DecodeDeviceIssuanceDetails(details)
	if err != nil {
		return postgres.DeviceIssuanceEnvelope{}, oauth.ErrUnavailable
	}
	copy(r.DeviceDigest[:], device)
	copy(r.UserDigest[:], user)
	r.Interval = time.Duration(seconds) * time.Second
	if _, err := identity.ParseCommandID(r.ID); err != nil || r.Tenant == "" || r.ClientID == "" || r.LookupVersion == 0 || r.CreatedAt.IsZero() || !r.ExpiresAt.After(r.CreatedAt) {
		return postgres.DeviceIssuanceEnvelope{}, oauth.ErrUnavailable
	}
	return r, nil
}

const deviceColumns = `device_id,tenant_id,client_id,lookup_version,device_digest,user_digest,state,version::text,last_command,created_at,expires_at,next_poll_at,interval_seconds,CASE WHEN octet_length(details::text)<=65536 THEN details ELSE NULL END`

type rowQuerier interface {
	QueryRow(context.Context, string, ...any) pgx.Row
}

func (s storage) lookup(ctx context.Context, query rowQuerier, tenant identity.TenantID, digest oauth.TokenDigest, user bool) (postgres.DeviceIssuanceEnvelope, error) {
	column := "device_digest"
	if user {
		column = "user_digest"
	}
	return scanDevice(query.QueryRow(ctx, `SELECT `+deviceColumns+` FROM `+s.schema+`.devices WHERE tenant_id=$1 AND lookup_version=$2 AND `+column+`=$3`, string(tenant), digest.KeyVersion, digest.Sum[:]))
}

func (s storage) LockUnique(ctx context.Context, w postgres.DeviceReadWork, scope postgres.DeviceLookupScope, lookups []postgres.DeviceLookup) error {
	locks := make([]int64, 0, 2*len(lookups))
	for _, lookup := range lookups {
		// Reinterpret all 64 keyed bits as PostgreSQL's signed bigint lock key.
		locks = append(locks, int64(binary.BigEndian.Uint64(lookup.User[:8])), int64(binary.BigEndian.Uint64(lookup.Device[:8])))
	}
	// Every retained version participates, so overlapping retained key sets
	// serialize rotation collisions. Global signed ordering avoids subset-order
	// deadlocks; PostgreSQL18 section 13.3.5 releases locks with this same Work.
	slices.Sort(locks)
	for _, key := range slices.Compact(locks) {
		rows, err := w.Query(ctx, `SELECT pg_advisory_xact_lock($1)`, key)
		if err != nil {
			return err
		}
		one := rows.Next()
		extra := rows.Next()
		rowErr := rows.Err()
		rows.Close()
		if !one || extra || rowErr != nil {
			return identity.UnavailableError{}
		}
	}
	for _, lookup := range lookups {
		rows, err := w.Query(ctx, `SELECT device_id FROM `+s.schema+`.devices WHERE tenant_id=$1 AND lookup_version=$2 AND (user_digest=$3 OR (client_id=$4 AND device_digest=$5)) AND device_id<>$6 LIMIT 1`, string(scope.TenantID), lookup.Version, lookup.User[:], scope.ClientID, lookup.Device[:], scope.RecordID)
		if err != nil {
			return err
		}
		found := rows.Next()
		rowErr := rows.Err()
		rows.Close()
		if rowErr != nil {
			return rowErr
		}
		if found {
			return deviceaccess.CodeCollisionError{}
		}
	}
	return nil
}

func (s storage) RequireRecord(ctx context.Context, w postgres.DeviceReadWork, lookup, expected postgres.DeviceRecord) error {
	return s.RequireIssuanceRecord(ctx, w, lookup, expected, nil)
}

func (s storage) RequireIssuanceRecord(ctx context.Context, w postgres.DeviceReadWork, lookup, expected postgres.DeviceRecord, subject *postgres.DeviceIssuanceSubject) error {
	rows, err := w.Query(ctx, `SELECT `+deviceColumns+` FROM `+s.schema+`.devices WHERE device_id=$1 AND tenant_id=$2 AND client_id=$3 FOR UPDATE`, lookup.ID, string(lookup.Tenant), lookup.ClientID)
	if err != nil {
		return err
	}
	if !rows.Next() {
		rows.Close()
		return identity.ForbiddenError{}
	}
	actual, err := scanDevice(rows)
	extra := rows.Next()
	rowErr := rows.Err()
	rows.Close()
	if err != nil || extra || rowErr != nil {
		return identity.UnavailableError{}
	}
	if !postgres.SameDeviceRecord(actual.DeviceRecord, expected) || !postgres.SameDeviceIssuanceSubject(actual.Subject, subject) {
		return identity.ConflictError{}
	}
	return nil
}

func (s storage) Apply(ctx context.Context, w postgres.DeviceWriteWork, m postgres.DeviceMutation, effect postgres.DeviceEffect) error {
	return s.ApplyIssuance(ctx, w, m, effect, nil)
}

func (s storage) ApplyIssuance(ctx context.Context, w postgres.DeviceWriteWork, m postgres.DeviceMutation, effect postgres.DeviceEffect, subject *postgres.DeviceIssuanceSubject) error {
	r := m.After
	details, err := postgres.EncodeDeviceIssuanceDetails(r.Details, subject)
	if err != nil {
		return err
	}
	defer clear(details)
	var n int64
	if m.Action == oauth.DeviceIssue {
		n, err = w.Exec(ctx, `INSERT INTO `+s.schema+`.devices(device_id,tenant_id,client_id,lookup_version,device_digest,user_digest,state,version,last_command,created_at,expires_at,next_poll_at,interval_seconds,details) VALUES($1,$2,$3,$4,$5,$6,$7,$8::numeric,$9,$10,$11,$12,$13,$14::jsonb)`, r.ID, string(r.Tenant), r.ClientID, r.LookupVersion, r.DeviceDigest[:], r.UserDigest[:], r.State, strconv.FormatUint(r.Version, 10), string(r.LastCommand), r.CreatedAt, r.ExpiresAt, r.NextPollAt, int64(r.Interval/time.Second), string(details))
	} else {
		n, err = w.Exec(ctx, `UPDATE `+s.schema+`.devices SET state=$4,version=$5::numeric,last_command=$6,next_poll_at=$7,interval_seconds=$8,details=$9::jsonb WHERE device_id=$1 AND tenant_id=$2 AND version=$3::numeric`, r.ID, string(r.Tenant), strconv.FormatUint(m.Before.Version, 10), r.State, strconv.FormatUint(r.Version, 10), string(r.LastCommand), r.NextPollAt, int64(r.Interval/time.Second), string(details))
	}
	if err != nil {
		return err
	}
	if n != 1 {
		return identity.ConflictError{}
	}
	b, life, digest := effect.Binding, effect.Lifecycle, effect.Digest
	n, err = w.Exec(ctx, `INSERT INTO `+s.schema+`.device_effects(tenant_id,command_id,operation_id,device_id,before_version,after_version,binding_digest) VALUES($1,$2,$3,$4,$5::numeric,$6::numeric,$7)`, string(r.Tenant), string(b.CommandID), b.OperationID, r.ID, strconv.FormatUint(life.BeforeVersion, 10), strconv.FormatUint(life.AfterVersion, 10), digest[:])
	if err != nil {
		return err
	}
	if n != 1 {
		return identity.ConflictError{}
	}
	return nil
}

func (s storage) Recover(ctx context.Context, w postgres.DeviceReadWork, effect postgres.DeviceEffect) (kernel.RecoveryStatus, error) {
	b, life := effect.Binding, effect.Lifecycle
	rows, err := w.Query(ctx, `SELECT device_id,before_version::text,after_version::text,binding_digest FROM `+s.schema+`.device_effects WHERE tenant_id=$1 AND command_id=$2 AND operation_id=$3 AND device_id=$4`, string(b.TenantID), string(b.CommandID), b.OperationID, b.RecordID)
	if err != nil {
		return kernel.RecoveryUnknown, err
	}
	defer rows.Close()
	if !rows.Next() {
		rowErr := rows.Err()
		rows.Close()
		if rowErr != nil {
			return kernel.RecoveryUnknown, rowErr
		}
		// Missing immutable evidence cannot prove noncommit when command-owned
		// state remains. Creation owns the ID; later mutations own LastCommand.
		state, err := w.Query(ctx, `SELECT EXISTS(SELECT 1 FROM `+s.schema+`.devices WHERE device_id=$1 AND tenant_id=$2 AND (last_command=$3 OR $4::boolean))`, b.RecordID, string(b.TenantID), string(b.CommandID), b.OperationID == "identity.oauth-server.device-authorize")
		if err != nil {
			return kernel.RecoveryUnknown, err
		}
		var contradiction bool
		one := state.Next()
		if !one || state.Scan(&contradiction) != nil || state.Next() || state.Err() != nil {
			state.Close()
			return kernel.RecoveryUnknown, identity.UnavailableError{}
		}
		state.Close()
		if contradiction {
			return kernel.RecoveryUnknown, nil
		}
		return kernel.RecoveryNotCommitted, nil
	}
	var id, before, after string
	var digest []byte
	if rows.Scan(&id, &before, &after, &digest) != nil || rows.Next() || rows.Err() != nil {
		return kernel.RecoveryUnknown, identity.UnavailableError{}
	}
	if id != b.RecordID || before != strconv.FormatUint(life.BeforeVersion, 10) || after != strconv.FormatUint(life.AfterVersion, 10) || !hmac.Equal(digest, effect.Digest[:]) {
		return kernel.RecoveryUnknown, identity.UnavailableError{}
	}
	return kernel.RecoveryCommitted, nil
}
