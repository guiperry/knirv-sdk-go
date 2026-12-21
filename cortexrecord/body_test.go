package cortexrecord

import (
	"crypto/sha256"
	"encoding/hex"
	"testing"
)

// Golden bytes, computed outside Go (python json.dumps over the struct order)
// and pinned here and in the backend's TestCanonicalBodyGoldenUnchangedAfterMove.
const (
	goldenBodyJSON = `{"record_id":"rec-golden","owner_cortex_id":"cortex-owner-C","type":"error_node","visibility":"private","schema_version":"1","content_hash":"sha256:abc","creation_time_unix":1700000000}`
	goldenBodySHA  = "bc959c59e542bc4821352580fc890fde166a432a8cd737099e3aff748ca92669"
	goldenGrantV1  = `{"schema":"knirv.cortex.child_grant.v1","grant_id":"g-1","owner_cortex_id":"cortex-owner-C","child_alg":"secp256k1","child_public_key":"021111111111111111111111111111111111111111111111111111111111111111","child_address":"knirv1child","record_scope":"error_node","cap_nrn":100,"issued_at_unix":1700000000,"expires_at_unix":1700003600}`
	goldenGrantV1S = "f0a883b07d56bd0b2804c01f170bffd50b5c8143989dd9a6504b5b67533fc974"
	goldenGrantV2  = `{"schema":"knirv.cortex.child_grant.v2","grant_id":"g-1","owner_cortex_id":"cortex-owner-C","child_alg":"secp256k1","child_public_key":"021111111111111111111111111111111111111111111111111111111111111111","child_address":"knirv1child","record_scope":"error_node","cap_nrn":100,"issued_at_unix":1700000000,"expires_at_unix":1700003600,"device_id":"dev-1"}`
	goldenGrantV2S = "d348edd8eece1e6d8b305e8f193c8496187dd7fe41cdcbd16b4db911ea8eb412"
)

func shaHex(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

func goldenBody() RecordBody {
	return RecordBody{RecordID: "rec-golden", OwnerCortexID: testOwner, Type: "error_node",
		Visibility: VisibilityPrivate, SchemaVersion: "1", ContentHash: "sha256:abc", CreationTimeUnix: 1_700_000_000}
}

func goldenGrant(schema, device string) ChildGrant {
	return ChildGrant{Schema: schema, GrantID: "g-1", OwnerCortexID: testOwner, ChildAlg: "secp256k1",
		ChildPublicKey: "02" + "1111111111111111111111111111111111111111111111111111111111111111",
		ChildAddress:   "knirv1child", RecordScope: "error_node", CapNRN: 100,
		IssuedAtUnix: 1_700_000_000, ExpiresAtUnix: 1_700_003_600, DeviceID: device}
}

func TestCanonicalBodyGolden(t *testing.T) {
	got, err := CanonicalRecordBody(goldenBody())
	wantNil(t, err, "canonical body")
	if string(got) != goldenBodyJSON {
		t.Fatalf("canonical body drifted:\n got %s\nwant %s", got, goldenBodyJSON)
	}
	if shaHex(got) != goldenBodySHA {
		t.Fatalf("canonical body sha = %s, want %s", shaHex(got), goldenBodySHA)
	}
}

func TestChildGrantCanonicalGolden(t *testing.T) {
	v1 := mustJSON(t, goldenGrant(ChildGrantSchema, ""))
	if string(v1) != goldenGrantV1 || shaHex(v1) != goldenGrantV1S {
		t.Fatalf("v1 grant bytes drifted (device_id must be omitted):\n got %s", v1)
	}
	v2 := mustJSON(t, goldenGrant(ChildGrantSchemaV2, "dev-1"))
	if string(v2) != goldenGrantV2 || shaHex(v2) != goldenGrantV2S {
		t.Fatalf("v2 grant bytes drifted:\n got %s", v2)
	}
}

func TestCanonicalBodyRefusals(t *testing.T) {
	cases := map[string]func(*RecordBody){
		"record_id":          func(b *RecordBody) { b.RecordID = "" },
		"owner_cortex_id":    func(b *RecordBody) { b.OwnerCortexID = "" },
		"type":               func(b *RecordBody) { b.Type = "" },
		"visibility empty":   func(b *RecordBody) { b.Visibility = "" },
		"visibility unknown": func(b *RecordBody) { b.Visibility = "shared" },
		"schema_version":     func(b *RecordBody) { b.SchemaVersion = "" },
		"content_hash":       func(b *RecordBody) { b.ContentHash = "" },
		"creation_time zero": func(b *RecordBody) { b.CreationTimeUnix = 0 },
		"creation_time neg":  func(b *RecordBody) { b.CreationTimeUnix = -1 },
	}
	for name, mutate := range cases {
		b := goldenBody()
		mutate(&b)
		if out, err := CanonicalRecordBody(b); err == nil || out != nil {
			t.Fatalf("%s: want a refusal, got %q, %v", name, out, err)
		}
	}
	b := goldenBody()
	b.Visibility = VisibilityPublic
	if _, err := CanonicalRecordBody(b); err != nil {
		t.Fatalf("public visibility must be accepted: %v", err)
	}
}
