// Package cortexrecord holds the F2 Cortex record types and their verifiers
// (artificial_identity_pivot.md section 15.0 F2; T-287 unit R0).
//
// It is the one copy of the record body, its canonical encoding, the owner
// child grant and the write gate, so the backend and KNIRVSERVER verify record
// writes with the same bytes and the same rules. It is Go-only and depends on
// the SDK signing package and the standard library; it never imports a host
// module, a registry or a store. The owner's key and the device list come in
// through the OwnerKeySource and DeviceSource interfaces, and every failure to
// resolve one is a refusal (fail closed).
package cortexrecord

import (
	"encoding/json"
	"errors"
	"fmt"
)

const (
	// PurposeRecordWrite is the single purpose under the knirv.cortex domain
	// for F2 record writes. The domain itself is knirvsigning.CortexDomain.
	PurposeRecordWrite = "record-write"

	// RecordWriteMaxTTLSeconds caps expires_at_unix - issued_at_unix for a
	// record-write envelope. Record writes are interactive, so a short cap.
	RecordWriteMaxTTLSeconds = 600

	// Visibility values for the F2 envelope.
	VisibilityPrivate = "private"
	VisibilityPublic  = "public"
)

var (
	// ErrReplayedRecord is returned when a record_id has already been consumed.
	ErrReplayedRecord = errors.New("cortex: record write replayed (record_id already consumed)")
	// ErrRecordWriteNotConfigured is returned when a required dependency is nil.
	ErrRecordWriteNotConfigured = errors.New("cortex: record-write verifier not configured (fail closed)")
)

// RecordBody is the F2 envelope body that the child key signs. Its canonical
// bytes are produced by CanonicalRecordBody and must be byte-identical on the
// signer and the verifier.
type RecordBody struct {
	RecordID         string `json:"record_id"`
	OwnerCortexID    string `json:"owner_cortex_id"`
	Type             string `json:"type"`
	Visibility       string `json:"visibility"`
	SchemaVersion    string `json:"schema_version"`
	ContentHash      string `json:"content_hash"`
	CreationTimeUnix int64  `json:"creation_time_unix"`
}

// CanonicalRecordBody returns the canonical payload bytes for a record body.
// Struct field declaration order is the canonical order (encoding/json).
func CanonicalRecordBody(b RecordBody) ([]byte, error) {
	if err := validateRecordBody(b); err != nil {
		return nil, err
	}
	out, err := json.Marshal(b)
	if err != nil {
		return nil, fmt.Errorf("cortex: marshal record body: %w", err)
	}
	return out, nil
}

func validateRecordBody(b RecordBody) error {
	switch {
	case b.RecordID == "":
		return errors.New("cortex: record_id is required")
	case b.OwnerCortexID == "":
		return errors.New("cortex: owner_cortex_id is required")
	case b.Type == "":
		return errors.New("cortex: type is required")
	case b.Visibility != VisibilityPrivate && b.Visibility != VisibilityPublic:
		return fmt.Errorf("cortex: visibility %q must be %q or %q", b.Visibility, VisibilityPrivate, VisibilityPublic)
	case b.SchemaVersion == "":
		return errors.New("cortex: schema_version is required")
	case b.ContentHash == "":
		return errors.New("cortex: content_hash is required")
	case b.CreationTimeUnix <= 0:
		return errors.New("cortex: creation_time_unix is required")
	}
	return nil
}
