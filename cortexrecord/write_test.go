package cortexrecord

import (
	"errors"
	"testing"
	"time"

	knirvsigning "github.com/guiperry/knirv-sdk-go/signing"
)

type countingGrants struct {
	inner ChildGrantVerifier
	calls int
}

func (c *countingGrants) VerifyChildGrant(g knirvsigning.SignedMessage, owner, child string, body RecordBody, now time.Time) error {
	c.calls++
	return c.inner.VerifyChildGrant(g, owner, child, body, now)
}

type failingNonces struct{}

func (failingNonces) Consume(string) (bool, error) { return false, errors.New("store down") }

func newWriteVerifier(t *testing.T) (*RecordWriteVerifier, *knirvsigning.MemoryNonceStore) {
	t.Helper()
	nonces := knirvsigning.NewMemoryNonceStore()
	return &RecordWriteVerifier{
		Owners:  ownerFor(t),
		Grants:  verifier(t, rawDevices{testDevice: goodDevice()}),
		Nonces:  nonces,
		ChainID: testChainID,
	}, nonces
}

func writeFor(t *testing.T, body RecordBody) RecordWrite {
	t.Helper()
	return RecordWrite{
		Signed: signWrite(t, childKey, body, 300),
		Body:   body,
		Grant:  signGrant(t, ownerKey, grantFor(t, body)),
	}
}

func TestWriteAcceptsThenRefusesReplay(t *testing.T) {
	v, _ := newWriteVerifier(t)
	w := writeFor(t, testBody("rec-w1"))
	wantNil(t, v.Verify(w, fixedNow), "control: valid write")
	wantIs(t, v.Verify(w, fixedNow), ErrReplayedRecord, "second write of the same record id")
}

func TestWriteFailsClosedOnMissingDependencies(t *testing.T) {
	w := writeFor(t, testBody("rec-w2"))
	good, _ := newWriteVerifier(t)
	var nilV *RecordWriteVerifier
	wantIs(t, nilV.Verify(w, fixedNow), ErrRecordWriteNotConfigured, "nil verifier")
	for name, mutate := range map[string]func(*RecordWriteVerifier){
		"nil owners": func(v *RecordWriteVerifier) { v.Owners = nil },
		"nil grants": func(v *RecordWriteVerifier) { v.Grants = nil },
		"nil nonces": func(v *RecordWriteVerifier) { v.Nonces = nil },
		"no chain":   func(v *RecordWriteVerifier) { v.ChainID = "" },
	} {
		v := *good
		mutate(&v)
		wantIs(t, v.Verify(w, fixedNow), ErrRecordWriteNotConfigured, name)
	}
}

func TestWriteOwnerMustBeActive(t *testing.T) {
	w := writeFor(t, testBody("rec-w3"))
	v, _ := newWriteVerifier(t)
	v.Owners = &fakeOwners{inactive: map[string]bool{testOwner: true}}
	wantIs(t, v.Verify(w, fixedNow), ErrOwnerNotActive, "revoked owner")
	v.Owners = &fakeOwners{keys: map[string]OwnerKey{}}
	wantIs(t, v.Verify(w, fixedNow), ErrOwnerNotRegistered, "unregistered owner")
	v.Owners = &fakeOwners{fail: errSource}
	wantIs(t, v.Verify(w, fixedNow), errSource, "owner source down")
}

func TestWriteTTLCapAndOverride(t *testing.T) {
	body := testBody("rec-w4")
	v, _ := newWriteVerifier(t)
	long := RecordWrite{Signed: signWrite(t, childKey, body, RecordWriteMaxTTLSeconds+1), Body: body, Grant: signGrant(t, ownerKey, grantFor(t, body))}
	if err := v.Verify(long, fixedNow); err == nil {
		t.Fatal("an envelope longer than the cap must be refused")
	}
	exact := testBody("rec-w4b")
	ok := RecordWrite{Signed: signWrite(t, childKey, exact, RecordWriteMaxTTLSeconds), Body: exact, Grant: signGrant(t, ownerKey, grantFor(t, exact))}
	wantNil(t, v.Verify(ok, fixedNow), "control: ttl exactly at the cap")
	tight, _ := newWriteVerifier(t)
	tight.MaxTTLSeconds = 100
	if err := tight.Verify(writeFor(t, testBody("rec-w4c")), fixedNow); err == nil {
		t.Fatal("MaxTTLSeconds override must tighten the cap")
	}
}

func TestWritePayloadMustEqualBody(t *testing.T) {
	v, _ := newWriteVerifier(t)
	signed := testBody("rec-w5")
	w := writeFor(t, signed)
	w.Body.ContentHash = "sha256:other"
	if err := v.Verify(w, fixedNow); err == nil {
		t.Fatal("a body that differs from the signed payload must be refused")
	}
	badBody := testBody("rec-w5b")
	badBody.Type = ""
	if err := v.Verify(RecordWrite{Body: badBody}, fixedNow); err == nil {
		t.Fatal("an invalid body must be refused before anything else")
	}
}

func TestWriteRefusedGrantDoesNotBurnNonce(t *testing.T) {
	body := testBody("rec-w6")
	v, nonces := newWriteVerifier(t)
	bad := writeFor(t, body)
	bad.Grant = signGrant(t, otherKey, grantFor(t, body)) // not the owner's key
	if err := v.Verify(bad, fixedNow); err == nil {
		t.Fatal("a grant by another key must be refused")
	}
	fresh, err := nonces.Consume(body.RecordID)
	wantNil(t, err, "probe")
	if !fresh {
		t.Fatal("a refused write consumed the record id")
	}
	// the id was just probed (consumed); use a new id for the positive control
	good := writeFor(t, testBody("rec-w6b"))
	wantNil(t, v.Verify(good, fixedNow), "control: a good write still passes")
}

func TestWriteConsultsGrantBeforeConsumingNonce(t *testing.T) {
	body := testBody("rec-w7")
	v, nonces := newWriteVerifier(t)
	cg := &countingGrants{inner: verifier(t, rawDevices{testDevice: goodDevice()})}
	v.Grants = cg
	wantNil(t, v.Verify(writeFor(t, body), fixedNow), "valid write")
	if cg.calls != 1 {
		t.Fatalf("grant verifier called %d times, want 1", cg.calls)
	}
	if fresh, _ := nonces.Consume(body.RecordID); fresh {
		t.Fatal("an accepted write must have consumed its record id")
	}
}

func TestWriteNonceStoreErrorRefuses(t *testing.T) {
	v, _ := newWriteVerifier(t)
	v.Nonces = failingNonces{}
	if err := v.Verify(writeFor(t, testBody("rec-w8")), fixedNow); err == nil {
		t.Fatal("a nonce store error must refuse the write")
	}
}

func TestWriteEnvelopeDomainAndNonceBound(t *testing.T) {
	v, _ := newWriteVerifier(t)
	body := testBody("rec-w9")
	payload, err := CanonicalRecordBody(body)
	wantNil(t, err, "payload")
	wrongNonce, err := knirvsigning.SignMessage(childKey, knirvsigning.MessageEnvelope{
		SchemaVersion: knirvsigning.MessageSchemaVersion, Domain: knirvsigning.CortexDomain,
		Purpose: PurposeRecordWrite, ChainID: testChainID, Nonce: "another-id",
		IssuedAtUnix: fixedNow.Unix(), ExpiresAtUnix: fixedNow.Unix() + 300, Payload: payload,
	})
	wantNil(t, err, "sign")
	w := writeFor(t, body)
	w.Signed = wrongNonce
	if err := v.Verify(w, fixedNow); err == nil {
		t.Fatal("an envelope whose nonce is not the record id must be refused")
	}
}
