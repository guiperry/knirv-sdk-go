package cortexbundle

import "testing"

// goldenRecordBody is the canonical encoding the backend's
// cortex.CanonicalRecordBody produces for the same body. The backend test
// (recordwrite_test.go) holds the same literal; both must change together.
const goldenRecordBody = `{"record_id":"rec-00112233445566778899aabbccddeeff","owner_cortex_id":"cortex-00112233445566778899aabbccddeeff","type":"error_node","visibility":"private","schema_version":"1","content_hash":"sha256:abc","creation_time_unix":1700000000}`

func TestRecordBodyGoldenMatchesBackend(t *testing.T) {
	body := RecordBody{}
	body.RecordID = "rec-00112233445566778899aabbccddeeff"
	body.OwnerCortexID = "cortex-00112233445566778899aabbccddeeff"
	body.Type = "error_node"
	body.Visibility = VisibilityPrivate
	body.SchemaVersion = "1"
	body.ContentHash = "sha256:abc"
	body.CreationTimeUnix = 1_700_000_000
	got, err := CanonicalRecordBody(body)
	if err != nil {
		t.Fatalf("canonical body: %v", err)
	}
	if string(got) != goldenRecordBody {
		t.Fatalf("canonical body = %s, want %s", got, goldenRecordBody)
	}
}

func TestRecordBodyShapeRejected(t *testing.T) {
	valid := RecordBody{}
	valid.RecordID = "rec-1"
	valid.OwnerCortexID = "cortex-1"
	valid.Type = "t"
	valid.Visibility = VisibilityPrivate
	valid.SchemaVersion = "1"
	valid.ContentHash = "sha256:abc"
	valid.CreationTimeUnix = 1
	cases := map[string]func(*RecordBody){
		"empty record id":    func(b *RecordBody) { b.RecordID = "" },
		"empty owner":        func(b *RecordBody) { b.OwnerCortexID = "" },
		"empty type":         func(b *RecordBody) { b.Type = "" },
		"bad visibility":     func(b *RecordBody) { b.Visibility = "secret" },
		"empty schema":       func(b *RecordBody) { b.SchemaVersion = "" },
		"empty content hash": func(b *RecordBody) { b.ContentHash = "" },
		"zero time":          func(b *RecordBody) { b.CreationTimeUnix = 0 },
	}
	for name, mutate := range cases {
		body := valid
		mutate(&body)
		if _, err := CanonicalRecordBody(body); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
