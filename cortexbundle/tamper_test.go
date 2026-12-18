package cortexbundle

import (
	"encoding/base64"
	"testing"
)

func TestBundleChangedContentByteRejected(t *testing.T) {
	b, key := newTestBundle(t, "alpha")
	file := signBundle(t, key, b)
	parsed := decodeBundle(t, file)
	raw, err := base64.StdEncoding.DecodeString(parsed.Records[0].Content)
	if err != nil {
		t.Fatalf("decode content: %v", err)
	}
	raw[0] ^= 0x01
	parsed.Records[0].Content = base64.StdEncoding.EncodeToString(raw)
	wantVerifyError(t, encodeBundle(t, parsed), VerifyOptions{}, CodeContent)
}

func TestBundleWhitespaceByteRejected(t *testing.T) {
	b, key := newTestBundle(t, "alpha")
	file := signBundle(t, key, b)
	tampered := append([]byte(" "), file...)
	wantVerifyError(t, tampered, VerifyOptions{}, CodeCanonical)
}

func TestBundleChangedManifestFieldRejected(t *testing.T) {
	b, key := newTestBundle(t, "alpha")
	file := signBundle(t, key, b)
	parsed := decodeBundle(t, file)
	parsed.Manifest.SenderStemID = "stem-one"
	wantVerifyError(t, encodeBundle(t, parsed), VerifyOptions{}, CodeSignature)
}

func TestBundleMissingRecordRejected(t *testing.T) {
	b, key := newTestBundle(t, "alpha", "beta")
	file := signBundle(t, key, b)
	parsed := decodeBundle(t, file)
	parsed.Records = parsed.Records[:1]
	wantVerifyError(t, encodeBundle(t, parsed), VerifyOptions{}, CodeRecords)
}

func TestBundleExtraRecordRejected(t *testing.T) {
	b, key := newTestBundle(t, "alpha")
	file := signBundle(t, key, b)
	parsed := decodeBundle(t, file)
	extra := Record{RecordID: "rec-000000000000000000000000000000ff", Content: base64.StdEncoding.EncodeToString([]byte("extra"))}
	parsed.Records = append(parsed.Records, extra)
	wantVerifyError(t, encodeBundle(t, parsed), VerifyOptions{}, CodeRecords)
}

func TestBundleTamperedSignatureRejected(t *testing.T) {
	b, key := newTestBundle(t, "alpha")
	file := signBundle(t, key, b)
	parsed := decodeBundle(t, file)
	sig, err := base64.StdEncoding.DecodeString(parsed.Signature.Signature)
	if err != nil {
		t.Fatalf("decode signature: %v", err)
	}
	sig[0] ^= 0x01
	parsed.Signature.Signature = base64.StdEncoding.EncodeToString(sig)
	wantVerifyError(t, encodeBundle(t, parsed), VerifyOptions{}, CodeSignature)
}
