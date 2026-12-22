package dveevidence

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
	"time"

	knirvsigning "github.com/guiperry/knirv-sdk-go/signing"
)

var testBase = time.Date(2026, 11, 20, 12, 0, 0, 0, time.UTC)

const (
	testStemID = "stem-self"
	testKeyID  = "stem-self-key"
)

// seedSigner returns an SDK local secp256k1 session signer whose key is b repeated 32
// times (T-710: the Stem signs through the SDK envelope, not ed25519). keyID is kept
// for call-site symmetry; the registry entry is built from the signer's address.
func seedSigner(t *testing.T, keyID string, b byte) knirvsigning.RemoteSigner {
	t.Helper()
	key := make([]byte, 32)
	for i := range key {
		key[i] = b
	}
	s, err := knirvsigning.NewLocalSigner(key)
	if err != nil {
		t.Fatalf("NewLocalSigner(%s): %v", keyID, err)
	}
	return s
}

func testSigner(t *testing.T) knirvsigning.RemoteSigner {
	t.Helper()
	return seedSigner(t, testKeyID, 7)
}

// testRecord builds one completed, signed session record with a hash-chained
// event log (via the SDK core) and an artifact Merkle root.
func testRecord(t *testing.T, s knirvsigning.RemoteSigner, sessionID string, completed time.Time) SessionRecord {
	t.Helper()
	events, root, err := BuildEventLog([]Event{
		{Index: 0, Timestamp: completed.Add(-2 * time.Minute).Format(time.RFC3339), Type: "decision", Payload: json.RawMessage(`{"tool":"go test"}`)},
		{Index: 1, Timestamp: completed.Add(-time.Minute).Format(time.RFC3339), Type: "decision", Payload: json.RawMessage(`{"tool":"git push"}`)},
	})
	if err != nil {
		t.Fatalf("BuildEventLog: %v", err)
	}
	hashes := []string{"sha256:" + strings.Repeat("ab", 32)}
	b := Bundle{
		SchemaVersion:      SchemaVersion,
		SessionID:          sessionID,
		DVEID:              testStemID,
		UserID:             "user-1",
		ProjectID:          "proj-1",
		StartedAt:          completed.Add(-time.Hour).Format(time.RFC3339),
		CompletedAt:        completed.Format(time.RFC3339),
		WorkspaceBaseHash:  "sha256:" + strings.Repeat("01", 32),
		WorkspaceFinalHash: "sha256:" + strings.Repeat("02", 32),
		PolicyHash:         "sha256:" + strings.Repeat("03", 32),
		ToolRuns:           []ToolRun{{Tool: "go test"}},
		EventLogRoot:       root,
		ArtifactMerkleRoot: MerkleRoot(hashes),
	}
	if err := SignEnvelope(context.Background(), s, testKeyID, sessionTestChain, &b, completed); err != nil {
		t.Fatalf("SignEnvelope: %v", err)
	}
	return SessionRecord{Bundle: b, Evidence: &Evidence{Events: events, ArtifactHashes: hashes}}
}

func testExportRequest(t *testing.T, s knirvsigning.RemoteSigner, records []SessionRecord) ExportRequest {
	t.Helper()
	return ExportRequest{
		Signer:        s,
		SignerKeyID:   testKeyID,
		SignerChainID: sessionTestChain,
		StemID:        testStemID,
		Records:       records,
		From:          testBase,
		To:            testBase.Add(24 * time.Hour),
		ExportID:      "exp-1",
		CreatedAt:     testBase.Add(48 * time.Hour),
	}
}

// TestExportRangeSelectsHalfOpenRange is B1: [from, to) includes a record
// completed exactly at from, excludes one exactly at to, and keeps input order.
func TestExportRangeSelectsHalfOpenRange(t *testing.T) {
	s := testSigner(t)
	req := testExportRequest(t, s, []SessionRecord{
		testRecord(t, s, "s-before", testBase.Add(-time.Second)),
		testRecord(t, s, "s-at-from", testBase),
		testRecord(t, s, "s-inside", testBase.Add(12*time.Hour)),
		testRecord(t, s, "s-at-to", testBase.Add(24*time.Hour)),
		testRecord(t, s, "s-after", testBase.Add(25*time.Hour)),
	})
	x, err := ExportRange(req)
	if err != nil {
		t.Fatalf("ExportRange: %v", err)
	}
	var got []string
	for _, e := range x.Entries {
		got = append(got, e.Record.SessionID)
	}
	want := []string{"s-at-from", "s-inside"}
	if len(got) != len(want) || got[0] != want[0] || got[1] != want[1] {
		t.Fatalf("range selected %v, want %v (half-open [from, to))", got, want)
	}
	if x.EntryCount != len(x.Entries) {
		t.Fatalf("entry_count = %d, entries = %d", x.EntryCount, len(x.Entries))
	}
}

// TestExportRangeRefusals is B2-B7 and B14: every dishonest or unverifiable
// record is a refusal, never a silent skip.
func TestExportRangeRefusals(t *testing.T) {
	s := testSigner(t)
	fresh := func() ExportRequest {
		return testExportRequest(t, s, []SessionRecord{testRecord(t, s, "s-1", testBase.Add(time.Hour))})
	}
	cases := []struct {
		name string
		want string
		req  func() ExportRequest
	}{
		{"nil signer", "signer not configured", func() ExportRequest { r := fresh(); r.Signer = nil; return r }},
		{"empty stem", "stem id is required", func() ExportRequest { r := fresh(); r.StemID = ""; return r }},
		{"empty export id", "export id is required", func() ExportRequest { r := fresh(); r.ExportID = ""; return r }},
		{"export id with a space", "printable ASCII", func() ExportRequest { r := fresh(); r.ExportID = "exp 1"; return r }},
		{"export id not ASCII", "printable ASCII", func() ExportRequest { r := fresh(); r.ExportID = "exp-\u00e9"; return r }},
		{"empty range", "empty or inverted time range", func() ExportRequest { r := fresh(); r.To = r.From; return r }},
		{"inverted range", "empty or inverted time range", func() ExportRequest { r := fresh(); r.To = r.From.Add(-time.Hour); return r }},
		{"malformed completed_at", "invalid completed_at", func() ExportRequest {
			r := fresh()
			r.Records[0].Bundle.CompletedAt = "yesterday"
			return r
		}},
		{"empty selection", "no completed records in range", func() ExportRequest {
			r := fresh()
			r.From = testBase.Add(100 * time.Hour)
			r.To = testBase.Add(124 * time.Hour)
			return r
		}},
		{"unsigned record", "is unsigned", func() ExportRequest {
			r := fresh()
			r.Records[0].Bundle.Signature = nil
			return r
		}},
		{"record signed by another key id", "not the Stem key", func() ExportRequest {
			r := fresh()
			r.Records[0].Bundle.Signature = &Signature{KeyID: "someone-else", Algorithm: AlgorithmEd25519, Value: r.Records[0].Bundle.Signature.Value}
			return r
		}},
		{"record of another Stem", "not bound to the Stem", func() ExportRequest {
			r := fresh()
			r.Records[0].Bundle.DVEID = "stem-other"
			return r
		}},
		{"record without evidence", "no event-log evidence", func() ExportRequest {
			r := fresh()
			r.Records[0].Evidence = nil
			return r
		}},
		{"record with empty event log", "no event-log evidence", func() ExportRequest {
			r := fresh()
			r.Records[0].Evidence = &Evidence{}
			return r
		}},
		{"artifacts without artifact evidence", "no artifact evidence", func() ExportRequest {
			r := fresh()
			r.Records[0].Evidence.ArtifactHashes = nil
			return r
		}},
		{"corrupt signature bytes", "rejected", func() ExportRequest {
			r := fresh()
			sig := *r.Records[0].Bundle.Signature
			sig.Value = base64.StdEncoding.EncodeToString(make([]byte, ed25519.SignatureSize))
			r.Records[0].Bundle.Signature = &sig
			return r
		}},
		{"duplicate session", "duplicate session", func() ExportRequest {
			r := fresh()
			r.Records = append(r.Records, r.Records[0])
			return r
		}},
		{"feed without cortex", "cortex id is required", func() ExportRequest {
			r := fresh()
			r.Feed = goldenFeed()
			return r
		}},
		{"feed of another cortex", "does not match cortex id", func() ExportRequest {
			r := fresh()
			r.CortexID = "cortex-other"
			r.Feed = goldenFeed()
			return r
		}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, err := ExportRange(c.req())
			if err == nil {
				t.Fatalf("%s: ExportRange accepted it", c.name)
			}
			if !strings.Contains(err.Error(), c.want) {
				t.Fatalf("%s: error %q does not contain %q", c.name, err, c.want)
			}
		})
	}
}

// TestExportDigestChangesWithEvidence is B8: only the evidence changing must
// change the entry digest.
func TestExportDigestChangesWithEvidence(t *testing.T) {
	s := testSigner(t)
	rec := testRecord(t, s, "s-1", testBase.Add(time.Hour))
	before, err := EntryDigest(rec.Bundle, *rec.Evidence)
	if err != nil {
		t.Fatalf("EntryDigest: %v", err)
	}
	changed := *rec.Evidence
	changed.Events = append([]Event(nil), rec.Evidence.Events...)
	changed.Events[0].Payload = json.RawMessage(`{"tool":"git push"}`)
	after, err := EntryDigest(rec.Bundle, changed)
	if err != nil {
		t.Fatalf("EntryDigest: %v", err)
	}
	if before == after {
		t.Fatal("changing the evidence did not change the entry digest")
	}
}

// TestExportRootChangesWithEntry is B9: a different entry set gives a
// different entry root (the root always comes from the one SDK MerkleRoot).
func TestExportRootChangesWithEntry(t *testing.T) {
	s := testSigner(t)
	r1 := testRecord(t, s, "s-1", testBase.Add(time.Hour))
	r2 := testRecord(t, s, "s-2", testBase.Add(2*time.Hour))
	one, err := ExportRange(testExportRequest(t, s, []SessionRecord{r1}))
	if err != nil {
		t.Fatalf("ExportRange: %v", err)
	}
	two, err := ExportRange(testExportRequest(t, s, []SessionRecord{r1, r2}))
	if err != nil {
		t.Fatalf("ExportRange: %v", err)
	}
	if one.EntryRoot == "" || two.EntryRoot == "" {
		t.Fatal("entry root is empty")
	}
	if one.EntryRoot == two.EntryRoot {
		t.Fatal("adding an entry did not change the entry root")
	}
}

// TestExportNeverReturnsEmptyRoot is the checkable half of B15: a built export
// always carries a non-empty root equal to the one SDK MerkleRoot. The other
// half (core unavailable) needs a process-wide core reset that this no-go unit
// cannot reach; it is noted in the unit report.
func TestExportNeverReturnsEmptyRoot(t *testing.T) {
	s := testSigner(t)
	x, err := ExportRange(testExportRequest(t, s, []SessionRecord{testRecord(t, s, "s-1", testBase.Add(time.Hour))}))
	if err != nil {
		t.Fatalf("ExportRange: %v", err)
	}
	digests := make([]string, len(x.Entries))
	for i, e := range x.Entries {
		digests[i] = e.Digest
	}
	if want := MerkleRoot(digests); x.EntryRoot == "" || x.EntryRoot != want {
		t.Fatalf("entry_root = %q, want non-empty %q", x.EntryRoot, want)
	}
}

// TestExportIsDeterministic is B11: the same request gives byte-identical JSON.
func TestExportIsDeterministic(t *testing.T) {
	s := testSigner(t)
	req := testExportRequest(t, s, []SessionRecord{testRecord(t, s, "s-1", testBase.Add(time.Hour))})
	first, err := ExportRange(req)
	if err != nil {
		t.Fatalf("ExportRange: %v", err)
	}
	second, err := ExportRange(req)
	if err != nil {
		t.Fatalf("ExportRange: %v", err)
	}
	a, _ := json.Marshal(first)
	b, _ := json.Marshal(second)
	if !bytes.Equal(a, b) {
		t.Fatalf("two builds differ:\n%s\n%s", a, b)
	}
}

// TestExportCreatedAtDefaultsToClock is the builder's clock rule: created_at
// is read once when the caller does not supply it.
func TestExportCreatedAtDefaultsToClock(t *testing.T) {
	s := testSigner(t)
	req := testExportRequest(t, s, []SessionRecord{testRecord(t, s, "s-1", testBase.Add(time.Hour))})
	req.CreatedAt = time.Time{}
	x, err := ExportRange(req)
	if err != nil {
		t.Fatalf("ExportRange: %v", err)
	}
	if _, err := time.Parse(time.RFC3339, x.CreatedAt); err != nil {
		t.Fatalf("created_at %q is not RFC3339: %v", x.CreatedAt, err)
	}
}

// TestExportCarriesNoLabelOrKey is B13: a structured walk, not a substring
// search, over the serialized export. No hosting/scope/label/trust field and
// no public key may appear anywhere.
func TestExportCarriesNoLabelOrKey(t *testing.T) {
	s := testSigner(t)
	x, err := ExportRange(testExportRequest(t, s, []SessionRecord{testRecord(t, s, "s-1", testBase.Add(time.Hour))}))
	if err != nil {
		t.Fatalf("ExportRange: %v", err)
	}
	raw, err := json.Marshal(x)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	var tree any
	if err := json.Unmarshal(raw, &tree); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	banned := map[string]bool{
		"hosting": true, "hosting_tier": true, "proof_scope": true,
		"trust_label": true, "trust_level": true, "trust_authority": true, "authority": true,
		"public_key": true,
	}
	var walk func(v any, path string)
	walk = func(v any, path string) {
		switch node := v.(type) {
		case map[string]any:
			for k, child := range node {
				if banned[k] {
					t.Errorf("forbidden field %s%s in the serialized export", path, k)
				}
				walk(child, path+k+".")
			}
		case []any:
			for _, child := range node {
				walk(child, path)
			}
		}
	}
	walk(tree, "")
}

// TestClaimBindsEveryHeaderField is B10 on the builder side: every header field
// changes the manifest signing bytes (the verifier's half is mutant m10).
func TestClaimBindsEveryHeaderField(t *testing.T) {
	s := testSigner(t)
	x, err := ExportRange(testExportRequest(t, s, []SessionRecord{testRecord(t, s, "s-1", testBase.Add(time.Hour))}))
	if err != nil {
		t.Fatalf("ExportRange: %v", err)
	}
	base, err := ProofExportSigningBytes(ClaimFor(x))
	if err != nil {
		t.Fatalf("ProofExportSigningBytes: %v", err)
	}
	mutations := map[string]func(*ProofExport){
		"schema":             func(y *ProofExport) { y.Schema = "other" },
		"export_id":          func(y *ProofExport) { y.ExportID = "exp-2" },
		"stem_id":            func(y *ProofExport) { y.StemID = "stem-other" },
		"cortex_id":          func(y *ProofExport) { y.CortexID = "cortex-1" },
		"key_id":             func(y *ProofExport) { y.KeyID = "key-other" },
		"from":               func(y *ProofExport) { y.From = "2026-11-20T00:00:00Z" },
		"to":                 func(y *ProofExport) { y.To = "2026-11-21T00:00:00Z" },
		"created_at":         func(y *ProofExport) { y.CreatedAt = "2026-11-22T00:00:00Z" },
		"entry_count":        func(y *ProofExport) { y.EntryCount++ },
		"entry_root":         func(y *ProofExport) { y.EntryRoot = "sha256:" + strings.Repeat("00", 32) },
		"feed_digest":        func(y *ProofExport) { y.FeedDigest = "sha256:" + strings.Repeat("00", 32) },
		"attestation_digest": func(y *ProofExport) { y.AttestationDigest = "sha256:" + strings.Repeat("00", 32) },
	}
	for name, mutate := range mutations {
		y := *x
		mutate(&y)
		got, err := ProofExportSigningBytes(ClaimFor(&y))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if bytes.Equal(got, base) {
			t.Errorf("%s is not bound by the manifest claim", name)
		}
	}
}

// TestFeedDigestIsOverTheDecodedStruct is XREAD F1: the digest is canonical, so
// a pretty-printed feed and a compact one give the same value, and any field
// change gives another.
func TestFeedDigestIsOverTheDecodedStruct(t *testing.T) {
	feed := goldenFeed()
	canonical, err := FeedDigest(feed)
	if err != nil {
		t.Fatalf("FeedDigest: %v", err)
	}
	if canonical != goldenFeedDigest {
		t.Fatalf("feed digest = %q, want %q", canonical, goldenFeedDigest)
	}
	pretty, err := json.MarshalIndent(feed, "", "  ")
	if err != nil {
		t.Fatalf("marshal indent: %v", err)
	}
	var reparsed FeedExport
	if err := json.Unmarshal(pretty, &reparsed); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	fromPretty, err := FeedDigest(&reparsed)
	if err != nil {
		t.Fatalf("FeedDigest: %v", err)
	}
	if fromPretty != canonical {
		t.Fatalf("pretty-printed feed digest = %q, want %q (digest must not depend on whitespace)", fromPretty, canonical)
	}
	changed := *feed
	changed.LastCortexSeq++
	if got, _ := FeedDigest(&changed); got == canonical {
		t.Fatal("changing the feed did not change its digest")
	}
	if got, _ := FeedDigest(nil); got != "" {
		t.Fatalf("nil feed digest = %q, want empty", got)
	}
}

// TestExportBindsFeed: an embedded feed is bound by the manifest through
// feed_digest and the cortex id.
func TestExportBindsFeed(t *testing.T) {
	s := testSigner(t)
	req := testExportRequest(t, s, []SessionRecord{testRecord(t, s, "s-1", testBase.Add(time.Hour))})
	req.Feed = goldenFeed()
	req.CortexID = req.Feed.CortexID
	x, err := ExportRange(req)
	if err != nil {
		t.Fatalf("ExportRange: %v", err)
	}
	want, err := FeedDigest(req.Feed)
	if err != nil {
		t.Fatalf("FeedDigest: %v", err)
	}
	if x.FeedDigest != want || x.Feed == nil {
		t.Fatalf("feed_digest = %q, want %q", x.FeedDigest, want)
	}
	if claim := ClaimFor(x); claim.FeedDigest != want {
		t.Fatalf("claim feed_digest = %q, want %q", claim.FeedDigest, want)
	}
}

// TestExportBindsAttestation: an embedded attestation is bound by
// attestation_digest; it is a hint, never a label.
func TestExportBindsAttestation(t *testing.T) {
	s := testSigner(t)
	req := testExportRequest(t, s, []SessionRecord{testRecord(t, s, "s-1", testBase.Add(time.Hour))})
	req.HostAttestation = goldenAttestation()
	x, err := ExportRange(req)
	if err != nil {
		t.Fatalf("ExportRange: %v", err)
	}
	want, err := AttestationDigest(req.HostAttestation)
	if err != nil {
		t.Fatalf("AttestationDigest: %v", err)
	}
	if x.AttestationDigest != want || x.HostAttestation == nil {
		t.Fatalf("attestation_digest = %q, want %q", x.AttestationDigest, want)
	}
	changed := *req.HostAttestation
	changed.Body.Nonce = "nonce-other"
	if got, _ := AttestationDigest(&changed); got == want {
		t.Fatal("changing the attestation did not change its digest")
	}
	if got, _ := AttestationDigest(nil); got != "" {
		t.Fatalf("nil attestation digest = %q, want empty", got)
	}
}

// TestCanonicalPolicyHash is XREAD F2: the canonical policy encoding is named
// and stable under re-serialization, and different policies hash differently.
func TestCanonicalPolicyHash(t *testing.T) {
	p := &Policy{AllowedCommands: []string{"go test"}, DeniedCommands: []string{"git push --force"}, AllowNetwork: true}
	raw, err := json.Marshal(p)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	if string(raw) != goldenPolicyJSON {
		t.Fatalf("policy encoding drifted:\n got %s\nwant %s", raw, goldenPolicyJSON)
	}
	hash, err := CanonicalPolicyHash(p)
	if err != nil {
		t.Fatalf("CanonicalPolicyHash: %v", err)
	}
	if hash != goldenPolicyHash {
		t.Fatalf("policy hash = %q, want %q", hash, goldenPolicyHash)
	}
	// Same policy, different JSON field order and an explicit empty list.
	var reparsed Policy
	if err := json.Unmarshal([]byte(`{"allow_network":true,"denied_commands":["git push --force"],"allowed_credentials":[],"allowed_commands":["go test"]}`), &reparsed); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if got, _ := CanonicalPolicyHash(&reparsed); got != hash {
		t.Fatalf("re-serialized policy hash = %q, want %q", got, hash)
	}
	other := *p
	other.AllowNetwork = false
	if got, _ := CanonicalPolicyHash(&other); got == hash {
		t.Fatal("a different policy hashed the same")
	}
	if got, _ := CanonicalPolicyHash(nil); got != "" {
		t.Fatalf("nil policy hash = %q, want empty", got)
	}
}

// ---------------------------------------------------------------- golden vector
//
// B12: one fixed record, one claim, one feed, one attestation and one policy,
// each pinned by its exact Go JSON and its sha256. Any encoding drift (field
// order, escaping, digest tag, length prefix) turns these red. The export's
// entry_root is not pinned here: it is computed by the SDK core's MerkleRoot,
// which TestExportNeverReturnsEmptyRoot holds to the one implementation. The
// verifier's certificate_hash golden is S2's.

const (
	goldenRecordJSON   = `{"schema_version":"dve.bundle.v1","session_id":"sess-golden","dve_id":"stem-golden","user_id":"user-golden","project_id":"proj-golden","started_at":"2026-11-01T10:00:00Z","completed_at":"2026-11-01T11:00:00Z","workspace_base_hash":"sha256:0101010101010101010101010101010101010101010101010101010101010101","workspace_final_hash":"sha256:0202020202020202020202020202020202020202020202020202020202020202","policy_hash":"sha256:0303030303030303030303030303030303030303030303030303030303030303","tool_runs":null,"permission_decisions":null,"artifacts":null,"memvid_refs":null,"eventlog_root":"sha256:0404040404040404040404040404040404040404040404040404040404040404","artifact_merkle_root":"sha256:0505050505050505050505050505050505050505050505050505050505050505","signature":{"key_id":"golden-key","algorithm":"ed25519","value":"Z29sZGVuLXNpZ25hdHVyZQ=="}}`
	goldenEvidenceJSON = `{"events":[{"index":0,"timestamp":"2026-11-01T10:30:00Z","type":"decision","payload":{"step":"one"},"hash":"sha256:0606060606060606060606060606060606060606060606060606060606060606"}]}`
	goldenEntryDigest  = "sha256:ce114be99dd8b1fc0151d013a715bfd092e5e77af1f3c8ed2beb05c783ab2844"

	goldenClaimJSON        = `{"schema":"knirv.proof-export.v1","export_id":"golden-export","stem_id":"stem-golden","cortex_id":"cortex-golden","key_id":"golden-key","from":"2026-11-01T00:00:00Z","to":"2026-11-02T00:00:00Z","created_at":"2026-11-02T00:00:01Z","entry_count":1,"entry_root":"sha256:0707070707070707070707070707070707070707070707070707070707070707","feed_digest":"sha256:0808080808080808080808080808080808080808080808080808080808080808","attestation_digest":""}`
	goldenClaimSigningHash = "sha256:c8cedcc1df16792b0213d92d861866e89cb0a74bc255f9fc3a54773756a75b35"

	goldenFeedJSON   = `{"schema_version":2,"cortex_id":"cortex-golden","count":1,"first_cortex_seq":1,"last_cortex_seq":1,"entries":[{"schema_version":2,"seq":1,"prev_hash":"","cortex_seq":1,"cortex_prev_hash":"","cortex_id":"cortex-golden","grant_id":"grant-golden","stem_id":"stem-golden","connection_id":"","kind":"record","resource_id":"res-golden","ref_id":"ref-golden","amount_nrn":"0","time_unix":1762000000,"signed":{"envelope":"ZW52ZWxvcGUtYnl0ZXM=","signature":"c2lnbmF0dXJlLWJ5dGVz","public_key":"cHVibGljLWtleS1ieXRlcw==","address":"knirv1golden"}}]}`
	goldenFeedDigest = "sha256:f38e338979d065b268b91ddbb936cbc6ac3e14b716c5d61502aad1fc4b8c659a"

	goldenPolicyJSON = `{"allowed_commands":["go test"],"denied_commands":["git push --force"],"allow_network":true}`
	goldenPolicyHash = "sha256:1bd1b01e1724bc31a89dc8df07d50e84709f9aa5b8c9412f65249aa46210f210"

	goldenAttestationJSON   = `{"body":{"schema":"knirv.host-attestation.v1","host_id":"host-golden","stem_id":"stem-golden","tier":"knirv_hosted","issued_at_unix":1762000000,"expires_at_unix":1762003600,"nonce":"nonce-golden"},"key_id":"issuer-golden","signature":"YXR0ZXN0YXRpb24tc2lnbmF0dXJl"}`
	goldenAttestationDigest = "sha256:e3b182c1c66348f3ecaa3f4e8fcb6bcfb45ced97135433b3fb3c7e8226b1064b"
)

func goldenBundle() Bundle {
	return Bundle{
		SchemaVersion:      SchemaVersion,
		SessionID:          "sess-golden",
		DVEID:              "stem-golden",
		UserID:             "user-golden",
		ProjectID:          "proj-golden",
		StartedAt:          "2026-11-01T10:00:00Z",
		CompletedAt:        "2026-11-01T11:00:00Z",
		WorkspaceBaseHash:  "sha256:" + strings.Repeat("01", 32),
		WorkspaceFinalHash: "sha256:" + strings.Repeat("02", 32),
		PolicyHash:         "sha256:" + strings.Repeat("03", 32),
		EventLogRoot:       "sha256:" + strings.Repeat("04", 32),
		ArtifactMerkleRoot: "sha256:" + strings.Repeat("05", 32),
		Signature:          &Signature{KeyID: "golden-key", Algorithm: AlgorithmEd25519, Value: "Z29sZGVuLXNpZ25hdHVyZQ=="},
	}
}

func goldenEvidence() Evidence {
	return Evidence{Events: []Event{{
		Index:     0,
		Timestamp: "2026-11-01T10:30:00Z",
		Type:      "decision",
		Payload:   json.RawMessage(`{"step":"one"}`),
		Hash:      "sha256:" + strings.Repeat("06", 32),
	}}}
}

func goldenFeed() *FeedExport {
	signed := knirvsigning.SignedMessage{
		Envelope:  []byte("envelope-bytes"),
		Signature: []byte("signature-bytes"),
		PublicKey: []byte("public-key-bytes"),
		Address:   "knirv1golden",
	}
	return &FeedExport{
		SchemaVersion:  2,
		CortexID:       "cortex-golden",
		Count:          1,
		FirstCortexSeq: 1,
		LastCortexSeq:  1,
		Entries: []FeedEntry{{
			SchemaVersion: 2,
			Seq:           1,
			CortexSeq:     1,
			CortexID:      "cortex-golden",
			GrantID:       "grant-golden",
			StemID:        "stem-golden",
			Kind:          "record",
			ResourceID:    "res-golden",
			RefID:         "ref-golden",
			AmountNRN:     "0",
			TimeUnix:      1762000000,
			Signed:        signed,
		}},
	}
}

func goldenAttestation() *SignedHostAttestation {
	body := HostAttestationBody{
		Schema:        HostAttestationSchema,
		HostID:        "host-golden",
		StemID:        "stem-golden",
		Tier:          HostingKnirvHosted,
		IssuedAtUnix:  1762000000,
		ExpiresAtUnix: 1762003600,
		Nonce:         "nonce-golden",
	}
	return &SignedHostAttestation{
		Body:      body,
		KeyID:     "issuer-golden",
		Signature: []byte("attestation-signature"),
	}
}

func TestGoldenEntryDigest(t *testing.T) {
	rec, ev := goldenBundle(), goldenEvidence()
	recordJSON, err := json.Marshal(rec)
	if err != nil {
		t.Fatalf("marshal record: %v", err)
	}
	if string(recordJSON) != goldenRecordJSON {
		t.Fatalf("record encoding drifted:\n got %s\nwant %s", recordJSON, goldenRecordJSON)
	}
	evidenceJSON, err := json.Marshal(ev)
	if err != nil {
		t.Fatalf("marshal evidence: %v", err)
	}
	if string(evidenceJSON) != goldenEvidenceJSON {
		t.Fatalf("evidence encoding drifted:\n got %s\nwant %s", evidenceJSON, goldenEvidenceJSON)
	}
	digest, err := EntryDigest(rec, ev)
	if err != nil {
		t.Fatalf("EntryDigest: %v", err)
	}
	if digest != goldenEntryDigest {
		t.Fatalf("entry digest = %q, want %q", digest, goldenEntryDigest)
	}
}

func TestGoldenClaimSigningBytes(t *testing.T) {
	claim := ProofExportClaim{
		Schema:     ProofExportSchema,
		ExportID:   "golden-export",
		StemID:     "stem-golden",
		CortexID:   "cortex-golden",
		KeyID:      "golden-key",
		From:       "2026-11-01T00:00:00Z",
		To:         "2026-11-02T00:00:00Z",
		CreatedAt:  "2026-11-02T00:00:01Z",
		EntryCount: 1,
		EntryRoot:  "sha256:" + strings.Repeat("07", 32),
		FeedDigest: "sha256:" + strings.Repeat("08", 32),
	}
	raw, err := json.Marshal(claim)
	if err != nil {
		t.Fatalf("marshal claim: %v", err)
	}
	if string(raw) != goldenClaimJSON {
		t.Fatalf("claim encoding drifted:\n got %s\nwant %s", raw, goldenClaimJSON)
	}
	msg, err := ProofExportSigningBytes(claim)
	if err != nil {
		t.Fatalf("ProofExportSigningBytes: %v", err)
	}
	if !bytes.HasPrefix(msg, []byte(ProofExportSchema+"\x00")) {
		t.Fatalf("signing bytes do not start with the schema tag: %q", msg[:len(ProofExportSchema)+1])
	}
	if got := sha256Hex(msg); got != goldenClaimSigningHash {
		t.Fatalf("claim signing hash = %q, want %q", got, goldenClaimSigningHash)
	}
}

func TestGoldenFeedDigest(t *testing.T) {
	feed := goldenFeed()
	raw, err := json.Marshal(feed)
	if err != nil {
		t.Fatalf("marshal feed: %v", err)
	}
	if string(raw) != goldenFeedJSON {
		t.Fatalf("feed encoding drifted:\n got %s\nwant %s", raw, goldenFeedJSON)
	}
	if got, _ := FeedDigest(feed); got != goldenFeedDigest {
		t.Fatalf("feed digest = %q, want %q", got, goldenFeedDigest)
	}
}

func TestGoldenAttestationDigest(t *testing.T) {
	att := goldenAttestation()
	raw, err := json.Marshal(att)
	if err != nil {
		t.Fatalf("marshal attestation: %v", err)
	}
	if string(raw) != goldenAttestationJSON {
		t.Fatalf("attestation encoding drifted:\n got %s\nwant %s", raw, goldenAttestationJSON)
	}
	if got, _ := AttestationDigest(att); got != goldenAttestationDigest {
		t.Fatalf("attestation digest = %q, want %q", got, goldenAttestationDigest)
	}
}

// TestSignProofExportClaimEnvelopeRoundTrip (T-710, Q3 a): the manifest signature is
// an SDK envelope over the dedicated claim bytes. It verifies for the signer's
// address and chain, and fails over a changed export_id.
func TestSignProofExportClaimEnvelopeRoundTrip(t *testing.T) {
	s := testSigner(t)
	claim := ProofExportClaim{
		Schema:     ProofExportSchema,
		ExportID:   "exp-envelope-sign",
		StemID:     testStemID,
		CortexID:   "cortex-1",
		KeyID:      testKeyID,
		From:       testBase.Format(time.RFC3339),
		To:         testBase.Add(24 * time.Hour).Format(time.RFC3339),
		CreatedAt:  testBase.Add(48 * time.Hour).Format(time.RFC3339),
		EntryCount: 1,
		EntryRoot:  "sha256:" + strings.Repeat("07", 32),
		FeedDigest: "sha256:" + strings.Repeat("08", 32),
	}
	msg, err := ProofExportSigningBytes(claim)
	if err != nil {
		t.Fatalf("ProofExportSigningBytes: %v", err)
	}
	sig, err := SignProofExportClaim(s, testKeyID, sessionTestChain, claim, testBase.Add(48*time.Hour))
	if err != nil {
		t.Fatalf("SignProofExportClaim: %v", err)
	}
	if sig.KeyID != testKeyID || sig.Algorithm != SessionEnvelopeAlgorithm {
		t.Fatalf("signature header = (%q, %q), want (%q, %q)", sig.KeyID, sig.Algorithm, testKeyID, SessionEnvelopeAlgorithm)
	}
	if err := VerifyPayloadEnvelope(sig.Value, s.Address(), sessionTestChain, knirvsigning.PurposeDveEvidenceBundle, msg); err != nil {
		t.Fatalf("verify of manifest signature: %v", err)
	}
	tampered := claim
	tampered.ExportID = "exp-forged"
	tamperedMsg, err := ProofExportSigningBytes(tampered)
	if err != nil {
		t.Fatalf("ProofExportSigningBytes(tampered): %v", err)
	}
	if err := VerifyPayloadEnvelope(sig.Value, s.Address(), sessionTestChain, knirvsigning.PurposeDveEvidenceBundle, tamperedMsg); err == nil {
		t.Fatalf("manifest signature verified over a changed export_id")
	}
}
