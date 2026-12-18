package cortexbundle

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"testing"
	"time"

	knirvsigning "github.com/guiperry/knirv-sdk-go/signing"
)

const testChainID = "knirv-testnet-1"

func testNow() time.Time {
	return time.Unix(1_800_000_000, 0)
}

// testKey returns a fresh random secp256k1 private key accepted by the core.
func testKey(t *testing.T) []byte {
	t.Helper()
	for attempt := 0; attempt < 16; attempt++ {
		key := make([]byte, 32)
		if _, err := rand.Read(key); err != nil {
			t.Fatalf("random key: %v", err)
		}
		if _, err := knirvsigning.NewLocalSigner(key); err == nil {
			return key
		}
	}
	t.Fatal("could not derive a valid test key")
	return nil
}

// fillSender sets the manifest sender identity fields from key.
func fillSender(t *testing.T, key []byte, b *Bundle) {
	t.Helper()
	signer, err := knirvsigning.NewLocalSigner(key)
	if err != nil {
		t.Fatalf("signer: %v", err)
	}
	pub := signer.PublicKey()
	id, err := CortexID(pub)
	if err != nil {
		t.Fatalf("cortex id: %v", err)
	}
	b.Manifest.SenderPublicKey = hex.EncodeToString(pub)
	b.Manifest.SenderAddress = signer.Address()
	b.Manifest.SenderCortexID = id
}

func testRecordBody(t *testing.T, id string, at time.Time) RecordBody {
	t.Helper()
	body := RecordBody{}
	body.RecordID = id
	body.OwnerCortexID = "cortex-00000000000000000000000000000000"
	body.Type = "error_node"
	body.Visibility = VisibilityPrivate
	body.SchemaVersion = "1"
	body.CreationTimeUnix = at.Unix()
	hash, err := hashHex([]byte("stored blob"))
	if err != nil {
		t.Fatalf("content hash: %v", err)
	}
	body.ContentHash = hash
	return body
}

// newTestBundle returns a bundle carrying one record per content string, and
// the key that will sign it.
func newTestBundle(t *testing.T, contents ...string) (*Bundle, []byte) {
	t.Helper()
	key := testKey(t)
	b, err := NewBundle(testChainID, testNow())
	if err != nil {
		t.Fatalf("new bundle: %v", err)
	}
	for i, content := range contents {
		id := fmt.Sprintf("rec-%032x", i+1)
		if err := b.AddRecord(testRecordBody(t, id, testNow()), []byte(content)); err != nil {
			t.Fatalf("add record: %v", err)
		}
	}
	return b, key
}

func encodeBundle(t *testing.T, b *Bundle) []byte {
	t.Helper()
	file, err := Encode(b)
	if err != nil {
		t.Fatalf("encode: %v", err)
	}
	return file
}

func decodeBundle(t *testing.T, file []byte) *Bundle {
	t.Helper()
	b, err := Decode(file)
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	return b
}

func signBundle(t *testing.T, key []byte, b *Bundle) []byte {
	t.Helper()
	if err := Sign(key, b); err != nil {
		t.Fatalf("sign: %v", err)
	}
	return encodeBundle(t, b)
}

func verifyOptions(opts VerifyOptions) VerifyOptions {
	if opts.Now.IsZero() {
		// One minute after testNow so the envelope window is strictly inside.
		opts.Now = testNow().Add(time.Minute)
	}
	if opts.ChainID == "" && !opts.AnyChain {
		opts.ChainID = testChainID
	}
	return opts
}

func mustVerify(t *testing.T, file []byte, opts VerifyOptions) Bundle {
	t.Helper()
	got, err := Verify(file, verifyOptions(opts))
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	return got
}

func wantVerifyError(t *testing.T, file []byte, opts VerifyOptions, code string) {
	t.Helper()
	_, err := Verify(file, verifyOptions(opts))
	if err == nil {
		t.Fatalf("verify accepted the bundle, want error code %q", code)
	}
	var verr *Error
	if !errors.As(err, &verr) {
		t.Fatalf("verify error %v is not a *Error", err)
	}
	if code != "" && verr.Code != code {
		t.Fatalf("verify error code = %q (%v), want %q", verr.Code, err, code)
	}
}

// reSign signs the manifest as it is, without Sign's sender self-check, so
// tests can build bundles a correct signer would refuse.
func reSign(t *testing.T, key []byte, b *Bundle) {
	t.Helper()
	reSignWithNonce(t, key, b, b.Manifest.BundleID)
}

func reSignWithNonce(t *testing.T, key []byte, b *Bundle, nonce string) {
	t.Helper()
	payload, err := json.Marshal(b.Manifest)
	if err != nil {
		t.Fatalf("marshal manifest: %v", err)
	}
	signed, err := knirvsigning.SignMessage(key, knirvsigning.MessageEnvelope{
		SchemaVersion: knirvsigning.MessageSchemaVersion,
		Domain:        knirvsigning.CortexDomain,
		Purpose:       PurposeRecordBundle,
		ChainID:       b.Manifest.ChainID,
		Nonce:         nonce,
		IssuedAtUnix:  b.Manifest.CreatedAtUnix,
		ExpiresAtUnix: b.Manifest.ExpiresAtUnix,
		Payload:       payload,
	})
	if err != nil {
		t.Fatalf("re-sign: %v", err)
	}
	b.Signature = Signature{}
	b.Signature.Envelope = base64.StdEncoding.EncodeToString(signed.Envelope)
	b.Signature.Signature = base64.StdEncoding.EncodeToString(signed.Signature)
	b.Signature.PublicKey = base64.StdEncoding.EncodeToString(signed.PublicKey)
	b.Signature.Address = signed.Address
}
