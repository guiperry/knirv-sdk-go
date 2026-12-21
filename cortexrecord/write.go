package cortexrecord

import (
	"fmt"
	"time"

	knirvsigning "github.com/guiperry/knirv-sdk-go/signing"
)

// F2 record-write verification (artificial_identity_pivot.md section 15.0 F2 step 4).
//
// A Cortex record write is accepted only when ALL of the following hold, in
// this order, before the host stores the record:
//
//  1. The record body is well formed (record_id, owner_cortex_id, type,
//     visibility, schema_version, content_hash, creation_time_unix).
//  2. The owner Cortex is registered and ACTIVE (the OwnerKeySource).
//  3. The write envelope is a KNIRVSDK canonical message in domain
//     knirv.cortex / purpose record-write, bound to the chain, with
//     nonce == record_id, inside its validity window, signed by the child key
//     (VerifyMessage + VerifyMessagePayload, including low-S and the
//     byte-compare of the canonical record body).
//  4. The envelope's validity window is no longer than RecordWriteMaxTTLSeconds.
//  5. The child key that signed the write is authorised by an owner-signed
//     grant (GrantVerifier; ChildGrantVerifier is the production one).
//  6. record_id has not been consumed before (durable NonceStore; replay is a
//     duplicate rejection). The nonce is consumed LAST so a rejected attempt
//     does not burn an id.
//
// Any failure is a hard reject; nothing is stored. The verifier fails closed:
// a nil owner source, grant verifier or nonce store rejects every write.
//
// Crash gap (V T-287 n1): step 6 consumes the nonce before the caller stores
// the record, so a crash between the two burns the id without a record. The
// intended Nonces is the host's store-backed adapter, where the record store
// is the durable truth for "already written"; a caller that needs retry after
// a crash must make the store write and the nonce one durable step.

// GrantVerifier decides whether a child key is authorised to write a record.
// An implementation MUST:
//   - verify grant with knirvsigning.VerifyMessagePayload (or VerifyMessage)
//     under domain knirv.cortex, and require grant.Address to equal the owner
//     Cortex's registered key address - never a key taken from the request;
//   - require the grant to bind childAddress, ownerCortexID and the record
//     scope (body.Type / body.RecordID);
//   - fail closed when the owner key source is unavailable.
type GrantVerifier interface {
	VerifyChildGrant(grant knirvsigning.SignedMessage, ownerCortexID, childAddress string, body RecordBody, now time.Time) error
}

// RecordWrite is one write presented for verification.
type RecordWrite struct {
	// Signed is the child-key-signed F2 envelope.
	Signed knirvsigning.SignedMessage
	// Body is the record body the envelope's payload must equal.
	Body RecordBody
	// Grant is the owner-signed grant that authorises Signed's child key.
	Grant knirvsigning.SignedMessage
}

// RecordWriteVerifier verifies F2 record writes before storage.
type RecordWriteVerifier struct {
	Owners  OwnerKeySource
	Grants  GrantVerifier
	Nonces  knirvsigning.NonceStore
	ChainID string
	// MaxTTLSeconds overrides RecordWriteMaxTTLSeconds when > 0.
	MaxTTLSeconds int64
}

// Verify runs the F2 gate. It returns nil only when the write may be stored.
func (v *RecordWriteVerifier) Verify(w RecordWrite, now time.Time) error {
	if v == nil || v.Owners == nil || v.Grants == nil || v.Nonces == nil {
		return ErrRecordWriteNotConfigured
	}
	if v.ChainID == "" {
		return ErrRecordWriteNotConfigured
	}

	// 1. Body.
	payload, err := CanonicalRecordBody(w.Body)
	if err != nil {
		return err
	}

	// 2. Owner Cortex is registered and active.
	if _, err := resolveOwner(v.Owners, w.Body.OwnerCortexID); err != nil {
		return err
	}

	// 3. Envelope: domain, purpose, chain, nonce == record_id, window, low-S,
	//    signature, and payload byte-equal to the canonical record body.
	if err := knirvsigning.VerifyMessage(w.Signed, knirvsigning.CortexDomain, PurposeRecordWrite, v.ChainID, w.Body.RecordID, now); err != nil {
		return fmt.Errorf("cortex: record-write envelope rejected: %w", err)
	}
	if err := knirvsigning.VerifyMessagePayload(w.Signed, knirvsigning.CortexDomain, PurposeRecordWrite, v.ChainID, payload, now); err != nil {
		return fmt.Errorf("cortex: record-write payload rejected: %w", err)
	}

	// 4. TTL cap.
	parsed, err := knirvsigning.ParseMessageEnvelope(w.Signed.Envelope)
	if err != nil {
		return fmt.Errorf("cortex: parse record-write envelope: %w", err)
	}
	maxTTL := v.MaxTTLSeconds
	if maxTTL <= 0 {
		maxTTL = RecordWriteMaxTTLSeconds
	}
	if parsed.ExpiresAtUnix-parsed.IssuedAtUnix > maxTTL {
		return fmt.Errorf("cortex: record-write ttl %ds exceeds cap %ds", parsed.ExpiresAtUnix-parsed.IssuedAtUnix, maxTTL)
	}

	// 5. Grant-scoped child key authorised by the owner.
	if err := v.Grants.VerifyChildGrant(w.Grant, w.Body.OwnerCortexID, w.Signed.Address, w.Body, now); err != nil {
		return fmt.Errorf("cortex: child key not authorised by owner grant: %w", err)
	}

	// 6. Replay: consume record_id last.
	fresh, err := v.Nonces.Consume(w.Body.RecordID)
	if err != nil {
		return fmt.Errorf("cortex: consume record nonce: %w", err)
	}
	if !fresh {
		return ErrReplayedRecord
	}
	return nil
}
