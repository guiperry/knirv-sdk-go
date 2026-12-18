package cortexbundle

import (
	"bytes"
	"errors"
	"testing"
)

func TestBundleSignerNotManifestSenderRejected(t *testing.T) {
	b, keyA := newTestBundle(t, "alpha")
	file := signBundle(t, keyA, b)
	parsed := decodeBundle(t, file)
	keyB := testKey(t)
	reSign(t, keyB, parsed)
	wantVerifyError(t, encodeBundle(t, parsed), VerifyOptions{}, CodeSender)
}

func TestBundleCaseVariantKeyRejected(t *testing.T) {
	b, key := newTestBundle(t, "alpha")
	file := signBundle(t, key, b)
	tampered := bytes.Replace(file, []byte(`"schema":`), []byte(`"Schema":`), 1)
	if bytes.Equal(tampered, file) {
		t.Fatal("schema key not found")
	}
	wantVerifyError(t, tampered, VerifyOptions{}, CodeCanonical)
}

func TestBundleDuplicateKeyRejected(t *testing.T) {
	b, key := newTestBundle(t, "alpha")
	file := signBundle(t, key, b)
	tampered := bytes.Replace(file, []byte(`"schema":"`+SchemaVersion+`",`), []byte(`"schema":"`+SchemaVersion+`","schema":"`+SchemaVersion+`",`), 1)
	if bytes.Equal(tampered, file) {
		t.Fatal("schema field not found")
	}
	wantVerifyError(t, tampered, VerifyOptions{}, CodeCanonical)
}

func TestBundleNonCanonicalBase64Rejected(t *testing.T) {
	b, key := newTestBundle(t, "alpha")
	file := signBundle(t, key, b)
	parsed := decodeBundle(t, file)
	// "QR==" decodes to "A" only without strict padding-bit checks.
	parsed.Records[0].Content = "QR=="
	hash, err := hashHex([]byte("A"))
	if err != nil {
		t.Fatalf("hash: %v", err)
	}
	parsed.Manifest.Records[0].ContentHash = hash
	parsed.Manifest.Records[0].ContentLen = 1
	reSign(t, key, parsed)
	wantVerifyError(t, encodeBundle(t, parsed), VerifyOptions{}, CodeBase64)
}

func TestBundleEmptySignatureAddressRejected(t *testing.T) {
	b, key := newTestBundle(t, "alpha")
	file := signBundle(t, key, b)
	parsed := decodeBundle(t, file)
	parsed.Signature.Address = ""
	wantVerifyError(t, encodeBundle(t, parsed), VerifyOptions{}, CodeSender)
}

func TestBundleMalformedHexRejected(t *testing.T) {
	t.Run("sender key", func(t *testing.T) {
		b, key := newTestBundle(t, "alpha")
		file := signBundle(t, key, b)
		parsed := decodeBundle(t, file)
		parsed.Manifest.SenderPublicKey = "A" + parsed.Manifest.SenderPublicKey[1:]
		reSign(t, key, parsed)
		wantVerifyError(t, encodeBundle(t, parsed), VerifyOptions{}, CodeHex)
	})
	t.Run("content hash", func(t *testing.T) {
		b, key := newTestBundle(t, "alpha")
		file := signBundle(t, key, b)
		parsed := decodeBundle(t, file)
		parsed.Manifest.Records[0].ContentHash = "A" + parsed.Manifest.Records[0].ContentHash[1:]
		reSign(t, key, parsed)
		wantVerifyError(t, encodeBundle(t, parsed), VerifyOptions{}, CodeHex)
	})
}

func TestBundleEnvelopeNonceNotManifestRejected(t *testing.T) {
	b, key := newTestBundle(t, "alpha")
	file := signBundle(t, key, b)
	parsed := decodeBundle(t, file)
	other, err := NewBundleID()
	if err != nil {
		t.Fatalf("bundle id: %v", err)
	}
	reSignWithNonce(t, key, parsed, other)
	wantVerifyError(t, encodeBundle(t, parsed), VerifyOptions{}, CodeEnvelope)
}

func TestBundleZeroNowRejected(t *testing.T) {
	b, key := newTestBundle(t, "alpha")
	file := signBundle(t, key, b)
	_, err := Verify(file, VerifyOptions{ChainID: testChainID})
	if err == nil {
		t.Fatal("verified with a zero now")
	}
	var verr *Error
	if !errors.As(err, &verr) || verr.Code != CodeEnvelope {
		t.Fatalf("error = %v, want code %q", err, CodeEnvelope)
	}
}
