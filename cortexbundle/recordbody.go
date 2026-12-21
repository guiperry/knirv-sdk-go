package cortexbundle

import "encoding/json"

// RecordBody mirrors the F2 record body of the Cortex backend
// (backend_server/internal/cortex.RecordBody). The SDK cannot import the
// backend module, so the shape and its canonical encoding are mirrored here
// and pinned by a golden vector.
type RecordBody struct {
	RecordID         string `json:"record_id"`
	OwnerCortexID    string `json:"owner_cortex_id"`
	Type             string `json:"type"`
	Visibility       string `json:"visibility"`
	SchemaVersion    string `json:"schema_version"`
	ContentHash      string `json:"content_hash"`
	CreationTimeUnix int64  `json:"creation_time_unix"`
}

// Visibility values accepted in a record body.
const (
	VisibilityPrivate = "private"
	VisibilityPublic  = "public"
)

// CanonicalRecordBody returns the canonical payload bytes of a record body:
// json.Marshal in struct field order, after the same shape checks the backend
// applies.
func CanonicalRecordBody(b RecordBody) ([]byte, error) {
	if err := validateRecordBody(b); err != nil {
		return nil, err
	}
	out, err := json.Marshal(b)
	if err != nil {
		return nil, errf(CodeRecordBody, "marshal record body: %v", err)
	}
	return out, nil
}

func validateRecordBody(b RecordBody) error {
	switch {
	case b.RecordID == "":
		return errf(CodeRecordBody, "record_id is required")
	case b.OwnerCortexID == "":
		return errf(CodeRecordBody, "owner_cortex_id is required")
	case b.Type == "":
		return errf(CodeRecordBody, "type is required")
	case b.Visibility != VisibilityPrivate && b.Visibility != VisibilityPublic:
		return errf(CodeRecordBody, "visibility %q must be %q or %q", b.Visibility, VisibilityPrivate, VisibilityPublic)
	case b.SchemaVersion == "":
		return errf(CodeRecordBody, "schema_version is required")
	case b.ContentHash == "":
		return errf(CodeRecordBody, "content_hash is required")
	case b.CreationTimeUnix <= 0:
		return errf(CodeRecordBody, "creation_time_unix is required")
	}
	return validRecordID("record_id", b.RecordID)
}
