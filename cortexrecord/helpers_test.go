package cortexrecord

import (
	"encoding/json"
	"errors"
	"testing"
	"time"

	knirvsigning "github.com/guiperry/knirv-sdk-go/signing"
)

const (
	testChainID = "knirv-testnet-1"
	testOwner   = "cortex-owner-C"
	testDevice  = "dev-1"
)

// Synthetic secp256k1 scalars; no real key, vault or issuer key is used.
func testKey(n byte) []byte {
	k := make([]byte, 32)
	k[31] = n
	return k
}

var (
	ownerKey  = testKey(1)
	childKey  = testKey(2)
	otherKey  = testKey(3)
	fixedNow  = time.Unix(1_700_000_000, 0)
	errSource = errors.New("owner source is down")
)

func signerOf(t *testing.T, priv []byte) knirvsigning.RemoteSigner {
	t.Helper()
	s, err := knirvsigning.NewLocalSigner(priv)
	if err != nil {
		t.Fatalf("NewLocalSigner: %v", err)
	}
	return s
}

func testBody(recordID string) RecordBody {
	return RecordBody{
		RecordID: recordID, OwnerCortexID: testOwner, Type: "error_node",
		Visibility: VisibilityPrivate, SchemaVersion: "1", ContentHash: "sha256:abc",
		CreationTimeUnix: 1_700_000_000,
	}
}

// fakeOwners is an OwnerKeySource over a fixed map; a missing id is
// ErrOwnerNotRegistered, a listed id in `inactive` is ErrOwnerNotActive.
type fakeOwners struct {
	keys     map[string]OwnerKey
	inactive map[string]bool
	fail     error
	calls    int
}

func (f *fakeOwners) OwnerKey(id string) (OwnerKey, error) {
	f.calls++
	if f.fail != nil {
		return OwnerKey{}, f.fail
	}
	if f.inactive[id] {
		return OwnerKey{}, ErrOwnerNotActive
	}
	k, ok := f.keys[id]
	if !ok {
		return OwnerKey{}, ErrOwnerNotRegistered
	}
	return k, nil
}

func ownerFor(t *testing.T) *fakeOwners {
	t.Helper()
	return &fakeOwners{keys: map[string]OwnerKey{testOwner: {
		KeyFormat: KeyFormatSecp256k1, PublicKeyAlg: PublicKeyAlgSecp256k1,
		PublicKey: signerOf(t, ownerKey).PublicKey(),
	}}}
}

// rawDevices returns the stored device whatever its state: the verifier must
// re-check it on its own.
type rawDevices map[string]Device

func (r rawDevices) ActiveDevice(owner, id string, now time.Time) (*Device, error) {
	d, ok := r[id]
	if !ok {
		return nil, errors.New("no such device")
	}
	return &d, nil
}

func goodDevice() Device {
	return Device{OwnerCortexID: testOwner, DeviceID: testDevice, Active: true,
		ExpiresAtUnix: fixedNow.Unix() + 86400, MaxGrantTTLSec: 7200, ClassMaxGrantTTLSec: 7200}
}

// grantFor is a valid v2 grant payload for body signed by childKey.
func grantFor(t *testing.T, body RecordBody) ChildGrant {
	t.Helper()
	child := signerOf(t, childKey)
	return ChildGrant{
		Schema: ChildGrantSchemaV2, GrantID: "g-" + body.RecordID, OwnerCortexID: testOwner,
		ChildAlg: PublicKeyAlgSecp256k1, ChildPublicKey: hexOf(child.PublicKey()), ChildAddress: child.Address(),
		RecordScope: body.Type, CapNRN: 100, IssuedAtUnix: fixedNow.Unix(), ExpiresAtUnix: fixedNow.Unix() + 3600,
		DeviceID: testDevice,
	}
}

func hexOf(b []byte) string {
	const digits = "0123456789abcdef"
	out := make([]byte, 0, len(b)*2)
	for _, c := range b {
		out = append(out, digits[c>>4], digits[c&0xf])
	}
	return string(out)
}

func signGrant(t *testing.T, priv []byte, g ChildGrant) knirvsigning.SignedMessage {
	t.Helper()
	m, err := SignChildGrant(priv, testChainID, g)
	if err != nil {
		t.Fatalf("SignChildGrant: %v", err)
	}
	return m
}

func signWrite(t *testing.T, priv []byte, body RecordBody, ttl int64) knirvsigning.SignedMessage {
	t.Helper()
	payload, err := CanonicalRecordBody(body)
	if err != nil {
		t.Fatalf("CanonicalRecordBody: %v", err)
	}
	m, err := knirvsigning.SignMessage(priv, knirvsigning.MessageEnvelope{
		SchemaVersion: knirvsigning.MessageSchemaVersion, Domain: knirvsigning.CortexDomain,
		Purpose: PurposeRecordWrite, ChainID: testChainID, Nonce: body.RecordID,
		IssuedAtUnix: fixedNow.Unix(), ExpiresAtUnix: fixedNow.Unix() + ttl, Payload: payload,
	})
	if err != nil {
		t.Fatalf("SignMessage: %v", err)
	}
	return m
}

func verifier(t *testing.T, devices DeviceSource) ChildGrantVerifier {
	t.Helper()
	return NewChildGrantVerifier(ownerFor(t), testChainID, 1000, devices)
}

func mustJSON(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func wantIs(t *testing.T, got, want error, what string) {
	t.Helper()
	if !errors.Is(got, want) {
		t.Fatalf("%s: got %v, want errors.Is %v", what, got, want)
	}
}

func wantNil(t *testing.T, err error, what string) {
	t.Helper()
	if err != nil {
		t.Fatalf("%s: unexpected error: %v", what, err)
	}
}
