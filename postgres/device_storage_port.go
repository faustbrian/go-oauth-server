package oauthpostgres

import (
	"context"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
)

// DeviceRecord is the immutable-at-admission storage projection exchanged with
// the optional native device adapter. It is not an authorization grant.
type DeviceRecord = deviceRecord

// DeviceDetails is the stored device projection, including core-owned grant
// provenance when a real approval exists.
type DeviceDetails = deviceDetails

// DeviceMutation is the original checked before/after device row decision.
type DeviceMutation = deviceMutation

// DeviceLookupScope binds retained-key checks to the admitted issuer command.
type DeviceLookupScope struct {
	TenantID           identity.TenantID
	ClientID, RecordID string
}

// DeviceLookup carries only keyed digests, never bearer or user-code text.
type DeviceLookup struct {
	Version      uint32
	User, Device [32]byte
}

// DeviceEffect is calculated by the existing core phase. The device storage
// participant does not select a command, lifecycle or effect digest.
type DeviceEffect struct {
	Binding   identity.CommandBinding
	Lifecycle kernel.LifecyclePlan
	Digest    [32]byte
}

// DeviceReadWork is the query-only view of the current admitted Work. It does
// not provide a coordinator, pool, or administrative authority.
type DeviceReadWork interface {
	Query(context.Context, string, ...any) (*kernel.WorkRows, error)
}

// DeviceWriteWork adds the mutation view of that same admitted Work.
type DeviceWriteWork interface {
	DeviceReadWork
	Exec(context.Context, string, ...any) (int64, error)
}

type deviceStorage interface {
	LockUnique(context.Context, DeviceReadWork, DeviceLookupScope, []DeviceLookup) error
	RequireRecord(context.Context, DeviceReadWork, DeviceRecord, DeviceRecord) error
	Apply(context.Context, DeviceWriteWork, DeviceMutation, DeviceEffect) error
	Recover(context.Context, DeviceReadWork, DeviceEffect) (kernel.RecoveryStatus, error)
}

// DecodeDeviceDetails uses the core's existing strict codec for stored grant
// provenance. Storage adapters must not recreate the grant encoding.
func DecodeDeviceDetails(wire []byte) (DeviceDetails, error) {
	var details DeviceDetails
	err := decodeJSON(wire, &details)
	return details, err
}

// SameDeviceRecord compares canonical row values using the original native
// device comparison, including the immutable grant projection.
func SameDeviceRecord(a, b DeviceRecord) bool { return sameJSON(a, b) }
