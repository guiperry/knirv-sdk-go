package cortexbundle

import (
	"bytes"
	"fmt"
	"testing"
)

func TestBundleRoundTrip(t *testing.T) {
	b, key := newTestBundle(t, "alpha", "beta")
	file := signBundle(t, key, b)
	if !bytes.HasSuffix(file, []byte("\n")) {
		t.Fatal("bundle file does not end with a newline")
	}
	got := mustVerify(t, file, VerifyOptions{PinnedSender: b.Manifest.SenderCortexID})
	if got.Schema != SchemaVersion {
		t.Fatalf("schema = %q", got.Schema)
	}
	if len(got.Records) != 2 || len(got.Manifest.Records) != 2 {
		t.Fatalf("records = %d/%d", len(got.Records), len(got.Manifest.Records))
	}
	digest, err := ManifestDigest(got.Manifest)
	if err != nil {
		t.Fatalf("digest: %v", err)
	}
	if len(digest) != contentHashHexLen {
		t.Fatalf("digest = %q", digest)
	}
	again, err := Encode(&got)
	if err != nil {
		t.Fatalf("encode: %v", err)
	}
	if !bytes.Equal(again, file) {
		t.Fatal("round trip is not byte identical")
	}
	mustVerify(t, file, VerifyOptions{PinnedSender: b.Manifest.SenderAddress})
}

func TestBundleEmptyRejected(t *testing.T) {
	key := testKey(t)
	b, err := NewBundle(testChainID, testNow())
	if err != nil {
		t.Fatalf("new bundle: %v", err)
	}
	fillSender(t, key, b)
	if err := Sign(key, b); err == nil {
		t.Fatal("signed an empty bundle")
	}
	reSign(t, key, b)
	wantVerifyError(t, encodeBundle(t, b), VerifyOptions{}, CodeManifest)
}

func TestBundleUnknownFieldRejected(t *testing.T) {
	b, key := newTestBundle(t, "alpha")
	file := signBundle(t, key, b)
	tampered := bytes.Replace(file, []byte("{"), []byte(`{"unknown_field":true,`), 1)
	wantVerifyError(t, tampered, VerifyOptions{}, CodeParse)
}

func TestBundleGrantFieldRejected(t *testing.T) {
	b, key := newTestBundle(t, "alpha")
	file := signBundle(t, key, b)
	tampered := bytes.Replace(file, []byte(`"manifest":{`), []byte(`"manifest":{"grant":"owner-grant",`), 1)
	if bytes.Equal(tampered, file) {
		t.Fatal("manifest marker not found")
	}
	wantVerifyError(t, tampered, VerifyOptions{}, CodeParse)
}

func TestBundleRecordLimitRejected(t *testing.T) {
	key := testKey(t)
	b, err := NewBundle(testChainID, testNow())
	if err != nil {
		t.Fatalf("new bundle: %v", err)
	}
	for i := 0; i <= MaxRecordsPerBundle; i++ {
		id := fmt.Sprintf("rec-%032x", i+1)
		if err := b.AddRecord(testRecordBody(t, id, testNow()), []byte("x")); err != nil {
			t.Fatalf("add record: %v", err)
		}
	}
	fillSender(t, key, b)
	reSign(t, key, b)
	wantVerifyError(t, encodeBundle(t, b), VerifyOptions{}, CodeLimit)
}

func TestBundleContentLimitRejected(t *testing.T) {
	key := testKey(t)
	b, err := NewBundle(testChainID, testNow())
	if err != nil {
		t.Fatalf("new bundle: %v", err)
	}
	content := bytes.Repeat([]byte("a"), MaxContentBytesPerRecord+1)
	if err := b.AddRecord(testRecordBody(t, "rec-00000000000000000000000000000001", testNow()), content); err != nil {
		t.Fatalf("add record: %v", err)
	}
	fillSender(t, key, b)
	reSign(t, key, b)
	wantVerifyError(t, encodeBundle(t, b), VerifyOptions{}, CodeLimit)
}

func TestBundleUnsortedRecordsRejected(t *testing.T) {
	b, key := newTestBundle(t, "alpha", "beta")
	file := signBundle(t, key, b)
	parsed := decodeBundle(t, file)
	parsed.Records[0], parsed.Records[1] = parsed.Records[1], parsed.Records[0]
	wantVerifyError(t, encodeBundle(t, parsed), VerifyOptions{}, CodeRecords)
}

func TestBundleDuplicateRecordIDRejected(t *testing.T) {
	b, key := newTestBundle(t, "alpha")
	file := signBundle(t, key, b)
	parsed := decodeBundle(t, file)
	parsed.Records = append(parsed.Records, parsed.Records[0])
	wantVerifyError(t, encodeBundle(t, parsed), VerifyOptions{}, CodeRecords)
}
