package oauthpostgres

import (
	"context"
	"encoding/json"
	"fmt"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	oauth "github.com/faustbrian/go-oauth-server"
)

// DeviceRecord is the immutable-at-admission storage projection exchanged with
// the optional native device adapter. It is not an authorization grant.
type DeviceRecord = deviceRecord

// DeviceDetails is the stored device projection, including core-owned grant
// provenance when a real approval exists.
type DeviceDetails = deviceDetails

// DeviceMutation is the original checked before/after device row decision.
type DeviceMutation struct {
	Action        oauth.DeviceAction
	Before, After DeviceRecord
	Condition     oauth.DeviceCondition
}

// DeviceIssuanceSubject is original password-session provenance, not a grant.
// Source contains only the session owner's sealed original fields, never a
// browser bearer or CSRF token. Optional Consent is selected by the native owner,
// not the device. All fields are immutable for the request lifetime.
type DeviceIssuanceSubject struct {
	User    identity.UserID
	Source  []identity.FeatureField
	Consent *DeviceIssuanceConsent `json:",omitempty"`
}

// DeviceIssuanceConsent records the native-selected consent identity and exact
// original epoch. It grants no authority by itself; every use checks the actual
// current consent under its original subject, tenant, client and scope binding.
type DeviceIssuanceConsent struct {
	ID                  string
	Version, Generation uint64
}

func (DeviceIssuanceSubject) Format(f fmt.State, _ rune) {
	_, _ = f.Write([]byte("oauth device issuance subject(redacted)"))
}

// DeviceIssuanceEnvelope adds optional subject provenance without changing the
// supported legacy storage projections. Both parts belong to the same row.
type DeviceIssuanceEnvelope struct {
	DeviceRecord
	Subject *DeviceIssuanceSubject
}

func (r DeviceIssuanceEnvelope) Format(f fmt.State, v rune) {
	r.DeviceRecord.Format(f, v)
}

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

type deviceIssuanceStorage interface {
	RequireIssuanceRecord(context.Context, DeviceReadWork, DeviceRecord, DeviceRecord, *DeviceIssuanceSubject) error
	ApplyIssuance(context.Context, DeviceWriteWork, DeviceMutation, DeviceEffect, *DeviceIssuanceSubject) error
}

type deviceIssuanceDetails struct {
	deviceDetails
	Issuance *DeviceIssuanceSubject `json:",omitempty"`
}

// DecodeDeviceIssuanceDetails preserves optional issuance provenance alongside
// the unchanged legacy projection. Strict old readers reject selected records;
// they cannot silently strip the same-subject restriction during a mutation.
func DecodeDeviceIssuanceDetails(wire []byte) (DeviceDetails, *DeviceIssuanceSubject, error) {
	var details deviceIssuanceDetails
	err := decodeJSON(wire, &details)
	return details.deviceDetails, details.Issuance, err
}

// EncodeDeviceIssuanceDetails uses the native strict shape for the same row.
// A nil subject retains the ordinary details encoding and unselected behavior.
func EncodeDeviceIssuanceDetails(details DeviceDetails, subject *DeviceIssuanceSubject) ([]byte, error) {
	return json.Marshal(deviceIssuanceDetails{deviceDetails: details, Issuance: subject})
}

// SameDeviceIssuanceSubject compares the complete original immutable evidence.
func SameDeviceIssuanceSubject(a, b *DeviceIssuanceSubject) bool { return sameJSON(a, b) }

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
