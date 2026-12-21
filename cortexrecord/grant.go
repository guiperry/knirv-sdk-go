package cortexrecord

// F2 child-grant verification (Q451 option C; T-226 D2 grant v2).
//
// The owner's master key is the public key registered for the owner Cortex. An
// owner grant is an SDK canonical message, signed by that master key, that
// names one grant-scoped child public key, the record scope it may write and,
// in v2, the device that holds the child key. The verifier trusts only the key
// an OwnerKeySource returns, never a key taken from the request.
//
// Fail closed: every miss rejects. Production accepts v2 only. The zero value
// of ChildGrantVerifier refuses v1 as well; NewChildGrantVerifier builds the
// production form. AcceptV1 exists for the compatibility tests of a host and a
// host must never set it from configuration: its non-test code may only pass on
// a value that is false in production (a source scan in each host pins this).

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	knirvsigning "github.com/guiperry/knirv-sdk-go/signing"
)

const (
	// ChildGrantSchema tags the v1 grant payload (no device; refused in production).
	ChildGrantSchema = "knirv.cortex.child_grant.v1"
	// ChildGrantSchemaV2 tags the v2 grant payload, which names its device.
	ChildGrantSchemaV2 = "knirv.cortex.child_grant.v2"
	// PurposeChildGrant is the envelope purpose under the knirv.cortex domain.
	PurposeChildGrant = "cortex-child-grant"
	// childGrantSkew is how far ahead of the verifier clock a grant may be issued.
	childGrantSkew = 30 * time.Second
)

var (
	ErrGrantNoPublicKey    = errors.New("cortex: owner has no registered public key (fail closed)")
	ErrGrantAlgUnsupported = errors.New("cortex: grant key algorithm is not supported by this verifier (fail closed)")
	ErrGrantMasterMismatch = errors.New("cortex: grant is not signed by the owner's registered master key")
	ErrGrantBinding        = errors.New("cortex: grant binding mismatch (owner, child, scope or grant id)")
	ErrGrantWindow         = errors.New("cortex: grant outside its validity window")
	ErrGrantCap            = errors.New("cortex: grant cap is zero, exceeds the verifier ceiling, or no ceiling is configured (fail closed)")
	ErrGrantNonCanonical   = errors.New("cortex: grant payload is not the canonical encoding")
	// ErrGrantSchemaUnsupported: a v1 grant presented to a production verifier.
	ErrGrantSchemaUnsupported = errors.New("cortex: grant schema not accepted by this verifier (v2 only; fail closed)")
	// ErrGrantDeviceInactive: step 5c refused the grant's device (not enrolled
	// for the owner, revoked, suspended or expired), or the grant TTL is above the
	// device or class ceiling, or no device source is configured.
	ErrGrantDeviceInactive = errors.New("cortex: grant device is not active, or the grant ttl is above its ceiling (fail closed)")
)

// ChildGrant is the owner-signed grant payload. Field order is fixed by the
// struct, so signer and verifier derive identical canonical bytes.
type ChildGrant struct {
	Schema         string `json:"schema"`
	GrantID        string `json:"grant_id"`
	OwnerCortexID  string `json:"owner_cortex_id"`
	ChildAlg       string `json:"child_alg"`
	ChildPublicKey string `json:"child_public_key"` // hex, compressed secp256k1
	ChildAddress   string `json:"child_address"`
	RecordScope    string `json:"record_scope"`
	CapNRN         uint64 `json:"cap_nrn"`
	IssuedAtUnix   int64  `json:"issued_at_unix"`
	ExpiresAtUnix  int64  `json:"expires_at_unix"`
	// DeviceID is the device that holds this grant's child key. Required in v2,
	// absent in v1 (omitempty keeps v1 canonical bytes unchanged).
	DeviceID string `json:"device_id,omitempty"`
}

// SignChildGrant signs g with the owner's master private key through the SDK
// canonical envelope. The envelope window is the grant's own window.
func SignChildGrant(masterPriv []byte, chainID string, g ChildGrant) (knirvsigning.SignedMessage, error) {
	payload, err := json.Marshal(g)
	if err != nil {
		return knirvsigning.SignedMessage{}, fmt.Errorf("cortex: marshal child grant: %w", err)
	}
	return knirvsigning.SignMessage(masterPriv, knirvsigning.MessageEnvelope{
		SchemaVersion: knirvsigning.MessageSchemaVersion, Domain: knirvsigning.CortexDomain,
		Purpose: PurposeChildGrant, ChainID: chainID, Nonce: "grant-" + g.GrantID,
		IssuedAtUnix: g.IssuedAtUnix, ExpiresAtUnix: g.ExpiresAtUnix, Payload: payload,
	})
}

// Device is the verifier's view of one enrolled device, as a DeviceSource
// returns it. The host maps its own record onto it; the verifier re-checks every
// field, so a lookup that is remote or stale cannot widen the rule.
type Device struct {
	OwnerCortexID string
	DeviceID      string
	// Active is true only for an enrolled device that is neither revoked nor suspended.
	Active bool
	// ExpiresAtUnix is when the enrolment ends.
	ExpiresAtUnix int64
	// MaxGrantTTLSec is the device's own grant TTL ceiling.
	MaxGrantTTLSec int64
	// ClassMaxGrantTTLSec is the TTL ceiling of the device class. It is zero or
	// negative when the class is unknown, which refuses every grant.
	ClassMaxGrantTTLSec int64
}

// DeviceSource resolves an enrolled, active, unexpired device of a Cortex. Any
// error means inactive.
type DeviceSource interface {
	ActiveDevice(ownerCortexID, deviceID string, now time.Time) (*Device, error)
}

// ChildGrantVerifier is the production GrantVerifier. Its trust anchor is the
// owner key an OwnerKeySource returns.
//
// MaxCapNRN is the verifier-configured ceiling for ChildGrant.CapNRN (a record
// write has no spend amount, so the cap bounds the grant). Zero means no
// ceiling is configured, and every grant is refused (fail closed).
//
// Devices is the step-5c device source; nil refuses every v2 grant. AcceptV1 is
// false unless a compatibility test sets it; see the file comment.
type ChildGrantVerifier struct {
	Owners    OwnerKeySource
	ChainID   string
	MaxCapNRN uint64
	Devices   DeviceSource
	AcceptV1  bool
}

// NewChildGrantVerifier is the production constructor: v2 grants only.
func NewChildGrantVerifier(owners OwnerKeySource, chainID string, maxCapNRN uint64, devices DeviceSource) ChildGrantVerifier {
	return ChildGrantVerifier{Owners: owners, ChainID: chainID, MaxCapNRN: maxCapNRN, Devices: devices}
}

// VerifyChildGrant checks grant for the write of body by childAddress under
// ownerCortexID. Checks, in order, all fail closed:
//  1. the owner resolves through the OwnerKeySource (registered and active);
//  2. the key is present, format secp256k1 (ML-DSA refused), alg secp256k1;
//  3. grant signer key equals the owner's key, and grant address is its address;
//  4. grant payload is canonical and its signature verifies (domain, purpose, chain, window);
//  5. schema (v2; v1 only when AcceptV1), owner, grant id, scope (== body.Type),
//     child address and, for v2, a non-empty device id (v1 must carry none);
//     5c. v2: the device is enrolled for the owner, active and unexpired, and the
//     grant TTL is within min(device MaxGrantTTLSec, class ceiling);
//     6b. cap: non-zero and at most MaxCapNRN (no ceiling = refuse);
//  6. child public key derives childAddress;
//  7. the grant window is valid at now.
//
// The request envelope itself is verified by RecordWriteVerifier step 3, which
// checks its signature against its own embedded key. childAddress is that key's
// address, so the child key checked here is the one that signed the write.
func (v ChildGrantVerifier) VerifyChildGrant(grant knirvsigning.SignedMessage, ownerCortexID, childAddress string, body RecordBody, now time.Time) error {
	if v.Owners == nil || v.ChainID == "" {
		return ErrRecordWriteNotConfigured
	}

	// 1. Owner: registered and active.
	owner, err := resolveOwner(v.Owners, ownerCortexID)
	if err != nil {
		return fmt.Errorf("cortex: grant owner: %w", err)
	}

	// 2. Registered master key present and of a supported algorithm.
	if owner.KeyFormat != KeyFormatSecp256k1 || owner.PublicKeyAlg != PublicKeyAlgSecp256k1 {
		if owner.KeyFormat == KeyFormatMLDSA {
			return ErrGrantAlgUnsupported
		}
		return ErrGrantNoPublicKey
	}
	if len(owner.PublicKey) == 0 {
		return ErrGrantNoPublicKey
	}
	if err := validSecp256k1Key(owner.PublicKey); err != nil {
		return fmt.Errorf("%w: %v", ErrGrantNoPublicKey, err)
	}

	// 3. Grant signed by the registered master key, not by any other key.
	masterAddr, err := knirvsigning.Address(owner.PublicKey, knirvsigning.DefaultAddressPrefix)
	if err != nil {
		return fmt.Errorf("cortex: derive master address: %w", err)
	}
	if !bytes.Equal(grant.PublicKey, owner.PublicKey) || grant.Address != masterAddr {
		return ErrGrantMasterMismatch
	}

	// 4. Canonical payload and signature.
	parsed, err := knirvsigning.ParseMessageEnvelope(grant.Envelope)
	if err != nil {
		return fmt.Errorf("cortex: parse grant envelope: %w", err)
	}
	var g ChildGrant
	if err := json.Unmarshal(parsed.Payload, &g); err != nil {
		return fmt.Errorf("cortex: parse grant payload: %w", err)
	}
	canonical, err := json.Marshal(g)
	if err != nil || !bytes.Equal(canonical, parsed.Payload) {
		return ErrGrantNonCanonical
	}
	if err := knirvsigning.VerifyMessagePayload(grant, knirvsigning.CortexDomain, PurposeChildGrant, v.ChainID, parsed.Payload, now); err != nil {
		return fmt.Errorf("cortex: grant signature rejected: %w", err)
	}

	// 5. Binding: schema, owner, grant id, scope, child address, device id.
	switch {
	case g.Schema == ChildGrantSchema && !v.AcceptV1:
		return ErrGrantSchemaUnsupported
	case g.Schema != ChildGrantSchema && g.Schema != ChildGrantSchemaV2:
		return fmt.Errorf("%w: schema %q", ErrGrantBinding, g.Schema)
	case g.Schema == ChildGrantSchemaV2 && g.DeviceID == "":
		return fmt.Errorf("%w: v2 grant without device id", ErrGrantBinding)
	case g.Schema == ChildGrantSchema && g.DeviceID != "":
		return fmt.Errorf("%w: v1 grant carries a device id", ErrGrantBinding)
	case g.OwnerCortexID != ownerCortexID:
		return fmt.Errorf("%w: owner %q", ErrGrantBinding, g.OwnerCortexID)
	case g.GrantID == "":
		return fmt.Errorf("%w: empty grant id", ErrGrantBinding)
	case g.RecordScope == "" || g.RecordScope != body.Type:
		return fmt.Errorf("%w: scope %q does not cover record type %q", ErrGrantBinding, g.RecordScope, body.Type)
	case g.ChildAddress != childAddress:
		return fmt.Errorf("%w: child address", ErrGrantBinding)
	case g.ChildAlg != PublicKeyAlgSecp256k1:
		return ErrGrantAlgUnsupported
	}

	// 5c. v2: the named device must be active now, and the grant TTL within its ceilings.
	if g.Schema == ChildGrantSchemaV2 {
		if err := v.checkGrantDevice(g, now); err != nil {
			return err
		}
	}

	// 6. The child public key in the grant derives the address that wrote.
	childPub, err := hex.DecodeString(g.ChildPublicKey)
	if err != nil {
		return fmt.Errorf("%w: child public key is not hex", ErrGrantBinding)
	}
	if err := validSecp256k1Key(childPub); err != nil {
		return fmt.Errorf("%w: child public key: %v", ErrGrantBinding, err)
	}
	derived, err := knirvsigning.Address(childPub, knirvsigning.DefaultAddressPrefix)
	if err != nil || derived != childAddress {
		return fmt.Errorf("%w: child public key does not derive %q", ErrGrantBinding, childAddress)
	}

	// 6b. Cap: non-zero and within the verifier ceiling. No ceiling = refuse.
	if g.CapNRN == 0 || v.MaxCapNRN == 0 || g.CapNRN > v.MaxCapNRN {
		return fmt.Errorf("%w: cap %d, ceiling %d", ErrGrantCap, g.CapNRN, v.MaxCapNRN)
	}

	// 7. Validity window.
	if g.ExpiresAtUnix <= g.IssuedAtUnix {
		return ErrGrantWindow
	}
	if now.Unix() >= g.ExpiresAtUnix {
		return fmt.Errorf("%w: expired", ErrGrantWindow)
	}
	if time.Unix(g.IssuedAtUnix, 0).After(now.Add(childGrantSkew)) {
		return fmt.Errorf("%w: issued in the future", ErrGrantWindow)
	}
	return nil
}

// checkGrantDevice is step 5c. The device the source returns is re-checked here
// (owner, id, active, expiry), so a source that is remote or stale cannot widen
// the rule. Every refusal is ErrGrantDeviceInactive.
func (v ChildGrantVerifier) checkGrantDevice(g ChildGrant, now time.Time) error {
	if v.Devices == nil {
		return fmt.Errorf("%w: no device registry configured", ErrGrantDeviceInactive)
	}
	d, err := v.Devices.ActiveDevice(g.OwnerCortexID, g.DeviceID, now)
	if err != nil || d == nil {
		return ErrGrantDeviceInactive
	}
	if d.OwnerCortexID != g.OwnerCortexID || d.DeviceID != g.DeviceID || !d.Active || now.Unix() >= d.ExpiresAtUnix {
		return ErrGrantDeviceInactive
	}
	if d.ClassMaxGrantTTLSec <= 0 {
		return ErrGrantDeviceInactive
	}
	ttl := g.ExpiresAtUnix - g.IssuedAtUnix
	if d.MaxGrantTTLSec <= 0 || ttl > d.MaxGrantTTLSec || ttl > d.ClassMaxGrantTTLSec {
		return fmt.Errorf("%w: grant ttl %ds above device %ds or class %ds ceiling", ErrGrantDeviceInactive, ttl, d.MaxGrantTTLSec, d.ClassMaxGrantTTLSec)
	}
	return nil
}
