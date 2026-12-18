package cortexbundle

import (
	"encoding/base64"
	"encoding/json"
	"testing"
	"time"

	knirvsigning "github.com/guiperry/knirv-sdk-go/signing"
)

func TestBundleForeignSignatureRejected(t *testing.T) {
	b, key := newTestBundle(t, "alpha")
	file := signBundle(t, key, b)
	parsed := decodeBundle(t, file)
	payload, err := json.Marshal(map[string]string{"other": "message"})
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	signed, err := knirvsigning.SignMessage(key, knirvsigning.MessageEnvelope{
		SchemaVersion: knirvsigning.MessageSchemaVersion,
		Domain:        knirvsigning.CortexDomain,
		Purpose:       PurposeRecordBundle,
		ChainID:       parsed.Manifest.ChainID,
		Nonce:         parsed.Manifest.BundleID,
		IssuedAtUnix:  parsed.Manifest.CreatedAtUnix,
		ExpiresAtUnix: parsed.Manifest.ExpiresAtUnix,
		Payload:       payload,
	})
	if err != nil {
		t.Fatalf("sign foreign: %v", err)
	}
	parsed.Signature.Envelope = base64.StdEncoding.EncodeToString(signed.Envelope)
	parsed.Signature.Signature = base64.StdEncoding.EncodeToString(signed.Signature)
	wantVerifyError(t, encodeBundle(t, parsed), VerifyOptions{}, CodeSignature)
}

func TestBundleSenderIDMismatchRejected(t *testing.T) {
	b, key := newTestBundle(t, "alpha")
	file := signBundle(t, key, b)
	parsed := decodeBundle(t, file)
	parsed.Manifest.SenderCortexID = "cortex-ffffffffffffffffffffffffffffffff"
	reSign(t, key, parsed)
	wantVerifyError(t, encodeBundle(t, parsed), VerifyOptions{}, CodeSender)
}

func TestBundlePinnedSenderMismatchRejected(t *testing.T) {
	b, key := newTestBundle(t, "alpha")
	file := signBundle(t, key, b)
	wantVerifyError(t, file, VerifyOptions{PinnedSender: "cortex-ffffffffffffffffffffffffffffffff"}, CodePin)
	wantVerifyError(t, file, VerifyOptions{PinnedSender: "knirv1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq"}, CodePin)
}

func TestBundleExpiredEnvelopeRejected(t *testing.T) {
	created := testNow().Add(-400 * 24 * time.Hour)
	key := testKey(t)
	b, err := NewBundle(testChainID, created)
	if err != nil {
		t.Fatalf("new bundle: %v", err)
	}
	if err := b.AddRecord(testRecordBody(t, "rec-00000000000000000000000000000001", created), []byte("alpha")); err != nil {
		t.Fatalf("add record: %v", err)
	}
	file := signBundle(t, key, b)
	wantVerifyError(t, file, VerifyOptions{}, CodeSignature)
}
