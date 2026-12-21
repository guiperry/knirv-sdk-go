package cortexrecord

import (
	"encoding/json"
	"testing"

	knirvsigning "github.com/guiperry/knirv-sdk-go/signing"
)

func verify(t *testing.T, v ChildGrantVerifier, g ChildGrant, signedBy []byte, body RecordBody) error {
	t.Helper()
	return v.VerifyChildGrant(signGrant(t, signedBy, g), testOwner, signerOf(t, childKey).Address(), body, fixedNow)
}

func TestGrantAcceptsValidV2(t *testing.T) {
	body := testBody("rec-1")
	v := verifier(t, rawDevices{testDevice: goodDevice()})
	wantNil(t, verify(t, v, grantFor(t, body), ownerKey, body), "control: valid v2 grant")
}

func TestGrantV1RefusedByProductionAndZeroValue(t *testing.T) {
	body := testBody("rec-v1")
	g := grantFor(t, body)
	g.Schema, g.DeviceID = ChildGrantSchema, ""
	prod := verifier(t, rawDevices{})
	wantIs(t, verify(t, prod, g, ownerKey, body), ErrGrantSchemaUnsupported, "production constructor, v1")
	zero := ChildGrantVerifier{Owners: ownerFor(t), ChainID: testChainID, MaxCapNRN: 1000}
	wantIs(t, verify(t, zero, g, ownerKey, body), ErrGrantSchemaUnsupported, "zero-value AcceptV1, v1")
	on := zero
	on.AcceptV1 = true
	wantNil(t, verify(t, on, g, ownerKey, body), "control: AcceptV1 accepts v1")
	withDevice := g
	withDevice.DeviceID = testDevice
	wantIs(t, verify(t, on, withDevice, ownerKey, body), ErrGrantBinding, "v1 carrying a device id")
	noDevice := grantFor(t, body)
	noDevice.DeviceID = ""
	wantIs(t, verify(t, prod, noDevice, ownerKey, body), ErrGrantBinding, "v2 without a device id")
}

func TestGrantOwnerSourceFailsClosed(t *testing.T) {
	body := testBody("rec-own")
	g := grantFor(t, body)
	dev := rawDevices{testDevice: goodDevice()}

	down := verifier(t, dev)
	down.Owners = &fakeOwners{fail: errSource}
	err := verify(t, down, g, ownerKey, body)
	wantIs(t, err, errSource, "source error is wrapped, not swallowed")

	unknown := verifier(t, dev)
	unknown.Owners = &fakeOwners{keys: map[string]OwnerKey{}}
	wantIs(t, verify(t, unknown, g, ownerKey, body), ErrOwnerNotRegistered, "unregistered owner")

	revoked := verifier(t, dev)
	revoked.Owners = &fakeOwners{inactive: map[string]bool{testOwner: true}}
	wantIs(t, verify(t, revoked, g, ownerKey, body), ErrOwnerNotActive, "inactive owner")

	none := verifier(t, dev)
	none.Owners = nil
	wantIs(t, verify(t, none, g, ownerKey, body), ErrRecordWriteNotConfigured, "nil owner source")
	noChain := verifier(t, dev)
	noChain.ChainID = ""
	wantIs(t, verify(t, noChain, g, ownerKey, body), ErrRecordWriteNotConfigured, "empty chain id")
}

func TestGrantOwnerKeyShapeRefusals(t *testing.T) {
	body := testBody("rec-key")
	g := grantFor(t, body)
	good := signerOf(t, ownerKey).PublicKey()
	cases := []struct {
		name string
		key  OwnerKey
		want error
	}{
		{"ml-dsa key", OwnerKey{KeyFormat: KeyFormatMLDSA, PublicKeyAlg: "ml-dsa-65", PublicKey: good}, ErrGrantAlgUnsupported},
		{"alg mismatch", OwnerKey{KeyFormat: KeyFormatSecp256k1, PublicKeyAlg: "other", PublicKey: good}, ErrGrantNoPublicKey},
		{"no key", OwnerKey{KeyFormat: KeyFormatSecp256k1, PublicKeyAlg: PublicKeyAlgSecp256k1}, ErrGrantNoPublicKey},
		{"short key", OwnerKey{KeyFormat: KeyFormatSecp256k1, PublicKeyAlg: PublicKeyAlgSecp256k1, PublicKey: good[:32]}, ErrGrantNoPublicKey},
		{"bad prefix", OwnerKey{KeyFormat: KeyFormatSecp256k1, PublicKeyAlg: PublicKeyAlgSecp256k1, PublicKey: append([]byte{0x04}, good[1:]...)}, ErrGrantNoPublicKey},
	}
	for _, c := range cases {
		v := verifier(t, rawDevices{testDevice: goodDevice()})
		v.Owners = &fakeOwners{keys: map[string]OwnerKey{testOwner: c.key}}
		wantIs(t, verify(t, v, g, ownerKey, body), c.want, c.name)
	}
}

func TestGrantSignedByOtherKeyRefused(t *testing.T) {
	body := testBody("rec-forge")
	v := verifier(t, rawDevices{testDevice: goodDevice()})
	wantIs(t, verify(t, v, grantFor(t, body), otherKey, body), ErrGrantMasterMismatch, "grant signed by a key the registry does not hold")
}

func TestGrantBindingRefusals(t *testing.T) {
	body := testBody("rec-bind")
	v := verifier(t, rawDevices{testDevice: goodDevice()})
	mod := func(f func(*ChildGrant)) ChildGrant { g := grantFor(t, body); f(&g); return g }
	cases := map[string]ChildGrant{
		"scope":         mod(func(g *ChildGrant) { g.RecordScope = "other_type" }),
		"empty scope":   mod(func(g *ChildGrant) { g.RecordScope = "" }),
		"owner":         mod(func(g *ChildGrant) { g.OwnerCortexID = "cortex-other" }),
		"grant id":      mod(func(g *ChildGrant) { g.GrantID = "" }),
		"child address": mod(func(g *ChildGrant) { g.ChildAddress = "knirv1someoneelse" }),
		"schema":        mod(func(g *ChildGrant) { g.Schema = "knirv.cortex.child_grant.v9" }),
	}
	for name, g := range cases {
		wantIs(t, verify(t, v, g, ownerKey, body), ErrGrantBinding, name)
	}
	alg := grantFor(t, body)
	alg.ChildAlg = "ml-dsa-65"
	wantIs(t, verify(t, v, alg, ownerKey, body), ErrGrantAlgUnsupported, "child alg")
	pub := grantFor(t, body)
	pub.ChildPublicKey = hexOf(signerOf(t, otherKey).PublicKey())
	wantIs(t, verify(t, v, pub, ownerKey, body), ErrGrantBinding, "child public key does not derive the address")
	notHex := grantFor(t, body)
	notHex.ChildPublicKey = "zz"
	wantIs(t, verify(t, v, notHex, ownerKey, body), ErrGrantBinding, "child public key is not hex")
}

func TestGrantCapRefusals(t *testing.T) {
	body := testBody("rec-cap")
	dev := rawDevices{testDevice: goodDevice()}
	g := grantFor(t, body)
	zeroCap := g
	zeroCap.CapNRN = 0
	wantIs(t, verify(t, verifier(t, dev), zeroCap, ownerKey, body), ErrGrantCap, "zero cap")
	over := g
	over.CapNRN = 1001
	wantIs(t, verify(t, verifier(t, dev), over, ownerKey, body), ErrGrantCap, "cap above the ceiling")
	noCeiling := verifier(t, dev)
	noCeiling.MaxCapNRN = 0
	wantIs(t, verify(t, noCeiling, g, ownerKey, body), ErrGrantCap, "no ceiling configured")
	atCeiling := g
	atCeiling.CapNRN = 1000
	wantNil(t, verify(t, verifier(t, dev), atCeiling, ownerKey, body), "control: cap at the ceiling")
}

func TestGrantWindowRefusals(t *testing.T) {
	body := testBody("rec-win")
	v := verifier(t, rawDevices{testDevice: goodDevice()})
	// A grant the signer itself refuses to sign is a refusal too.
	refused := func(name string, g ChildGrant) {
		t.Helper()
		signed, err := SignChildGrant(ownerKey, testChainID, g)
		if err != nil {
			return
		}
		if err := v.VerifyChildGrant(signed, testOwner, signerOf(t, childKey).Address(), body, fixedNow); err == nil {
			t.Fatalf("%s: the grant must be refused", name)
		}
	}
	expired := grantFor(t, body)
	expired.IssuedAtUnix, expired.ExpiresAtUnix = fixedNow.Unix()-7200, fixedNow.Unix()-3600
	refused("expired", expired)
	future := grantFor(t, body)
	future.IssuedAtUnix, future.ExpiresAtUnix = fixedNow.Unix()+600, fixedNow.Unix()+3000
	refused("issued in the future", future)
	inverted := grantFor(t, body)
	inverted.ExpiresAtUnix = inverted.IssuedAtUnix
	refused("zero length", inverted)
}

func TestGrantDeviceChecks(t *testing.T) {
	body := testBody("rec-dev")
	g := grantFor(t, body)
	mod := func(f func(*Device)) Device { d := goodDevice(); f(&d); return d }
	bad := map[string]Device{
		"inactive":         mod(func(d *Device) { d.Active = false }),
		"expired":          mod(func(d *Device) { d.ExpiresAtUnix = fixedNow.Unix() }),
		"other owner":      mod(func(d *Device) { d.OwnerCortexID = "cortex-other" }),
		"other device":     mod(func(d *Device) { d.DeviceID = "dev-2" }),
		"ttl above device": mod(func(d *Device) { d.MaxGrantTTLSec = 3599 }),
		"ttl above class":  mod(func(d *Device) { d.ClassMaxGrantTTLSec = 3599 }),
		"unknown class":    mod(func(d *Device) { d.ClassMaxGrantTTLSec = 0 }),
		"no device ttl":    mod(func(d *Device) { d.MaxGrantTTLSec = 0 }),
	}
	for name, d := range bad {
		wantIs(t, verify(t, verifier(t, rawDevices{testDevice: d}), g, ownerKey, body), ErrGrantDeviceInactive, name)
	}
	wantIs(t, verify(t, verifier(t, rawDevices{}), g, ownerKey, body), ErrGrantDeviceInactive, "device not found")
	nilSource := verifier(t, nil)
	wantIs(t, verify(t, nilSource, g, ownerKey, body), ErrGrantDeviceInactive, "no device source configured")
	exact := goodDevice()
	exact.MaxGrantTTLSec, exact.ClassMaxGrantTTLSec = 3600, 3600
	wantNil(t, verify(t, verifier(t, rawDevices{testDevice: exact}), g, ownerKey, body), "control: ttl exactly at both ceilings")
}

func TestGrantNonCanonicalPayloadRefused(t *testing.T) {
	body := testBody("rec-canon")
	g := grantFor(t, body)
	pretty, err := json.MarshalIndent(g, "", " ")
	wantNil(t, err, "indent")
	signed, err := knirvsigning.SignMessage(ownerKey, knirvsigning.MessageEnvelope{
		SchemaVersion: knirvsigning.MessageSchemaVersion, Domain: knirvsigning.CortexDomain,
		Purpose: PurposeChildGrant, ChainID: testChainID, Nonce: "grant-" + g.GrantID,
		IssuedAtUnix: g.IssuedAtUnix, ExpiresAtUnix: g.ExpiresAtUnix, Payload: pretty,
	})
	wantNil(t, err, "sign")
	v := verifier(t, rawDevices{testDevice: goodDevice()})
	err = v.VerifyChildGrant(signed, testOwner, signerOf(t, childKey).Address(), body, fixedNow)
	wantIs(t, err, ErrGrantNonCanonical, "re-encoded payload")
}
