package dveevidence

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"strings"
	"testing"
	"time"

	knirvsigning "github.com/guiperry/knirv-sdk-go/signing"
)

const sessionTestChain = "knirv-test-1"

// sessionTestSigner returns an SDK local signer for a fixed test key. The key is a
// SHA-256 digest, a valid secp256k1 scalar with overwhelming probability.
func sessionTestSigner(t *testing.T, label string) knirvsigning.RemoteSigner {
	t.Helper()
	key := sha256.Sum256([]byte("dve-session-test:" + label))
	signer, err := knirvsigning.NewLocalSigner(key[:])
	if err != nil {
		t.Fatalf("NewLocalSigner(%s): %v", label, err)
	}
	return signer
}

func sessionTestBundle() *Bundle {
	return &Bundle{
		SchemaVersion: SchemaVersion, SessionID: "session", DVEID: "dve", UserID: "user", ProjectID: "project",
		WorkspaceBaseHash: "sha256:base", WorkspaceFinalHash: "sha256:final", EventBundleRoot: "sha256:event",
	}
}

// sessionTestRegistry registers one key id for one address on one chain.
func sessionTestRegistry(keyID, address, chainID string) SessionResolver {
	return ResolverFromSessionKeys(map[string]SessionKey{keyID: {Address: address, ChainID: chainID}})
}

func TestSessionEnvelopeVerifies(t *testing.T) {
	signer := sessionTestSigner(t, "good")
	bundle := sessionTestBundle()
	now := time.Unix(1_800_000_000, 0)
	if err := SignEnvelope(context.Background(), signer, "session-1", sessionTestChain, bundle, now); err != nil {
		t.Fatalf("SignEnvelope: %v", err)
	}
	if bundle.Signature == nil || bundle.Signature.Algorithm != SessionEnvelopeAlgorithm || bundle.Signature.KeyID != "session-1" {
		t.Fatalf("signature header = %+v", bundle.Signature)
	}
	ok, err := VerifySessionSignature(bundle, sessionTestRegistry("session-1", signer.Address(), sessionTestChain))
	if err != nil || !ok {
		t.Fatalf("VerifySessionSignature ok=%v err=%v, want valid", ok, err)
	}
}

func TestSessionEnvelopeTamperedEventRootRejected(t *testing.T) {
	signer := sessionTestSigner(t, "tamper")
	bundle := sessionTestBundle()
	now := time.Unix(1_800_000_000, 0)
	if err := SignEnvelope(context.Background(), signer, "session-1", sessionTestChain, bundle, now); err != nil {
		t.Fatal(err)
	}
	bundle.EventBundleRoot = "sha256:tampered"
	if ok, err := VerifySessionSignature(bundle, sessionTestRegistry("session-1", signer.Address(), sessionTestChain)); ok || err == nil {
		t.Fatalf("tampered event root accepted: ok=%v err=%v", ok, err)
	}
}

func TestSessionEnvelopeWrongChainRejected(t *testing.T) {
	signer := sessionTestSigner(t, "chain")
	bundle := sessionTestBundle()
	now := time.Unix(1_800_000_000, 0)
	if err := SignEnvelope(context.Background(), signer, "session-1", sessionTestChain, bundle, now); err != nil {
		t.Fatal(err)
	}
	// The registry says the key belongs to another chain: the envelope must not verify.
	if ok, err := VerifySessionSignature(bundle, sessionTestRegistry("session-1", signer.Address(), "knirv-other")); ok || err == nil {
		t.Fatalf("signature for another chain accepted: ok=%v err=%v", ok, err)
	}
}

func TestSessionEnvelopeUnknownKeyRejected(t *testing.T) {
	signer := sessionTestSigner(t, "unknown")
	bundle := sessionTestBundle()
	now := time.Unix(1_800_000_000, 0)
	if err := SignEnvelope(context.Background(), signer, "session-1", sessionTestChain, bundle, now); err != nil {
		t.Fatal(err)
	}
	if ok, err := VerifySessionSignature(bundle, ResolverFromSessionKeys(map[string]SessionKey{})); ok || err == nil {
		t.Fatalf("unregistered key id accepted: ok=%v err=%v", ok, err)
	}
}

func TestSessionEnvelopeAddressMismatchRejected(t *testing.T) {
	signer := sessionTestSigner(t, "mismatch")
	other := sessionTestSigner(t, "other")
	bundle := sessionTestBundle()
	now := time.Unix(1_800_000_000, 0)
	if err := SignEnvelope(context.Background(), signer, "session-1", sessionTestChain, bundle, now); err != nil {
		t.Fatal(err)
	}
	// The key id resolves, but to another signer's address: the message is foreign.
	if ok, err := VerifySessionSignature(bundle, sessionTestRegistry("session-1", other.Address(), sessionTestChain)); ok || err == nil {
		t.Fatalf("foreign-key signature accepted: ok=%v err=%v", ok, err)
	}
}

func TestSessionEnvelopeNilSignerRefused(t *testing.T) {
	bundle := sessionTestBundle()
	now := time.Unix(1_800_000_000, 0)
	if err := SignEnvelope(context.Background(), nil, "session-1", sessionTestChain, bundle, now); err == nil {
		t.Fatal("nil signer accepted")
	}
	if bundle.Signature != nil {
		t.Fatal("a refused sign left a signature on the bundle")
	}
}

func TestSessionEnvelopeEmptyKeyIDRefused(t *testing.T) {
	signer := sessionTestSigner(t, "empty-id")
	bundle := sessionTestBundle()
	if err := SignEnvelope(context.Background(), signer, "", sessionTestChain, bundle, time.Unix(1_800_000_000, 0)); err == nil {
		t.Fatal("empty key id accepted")
	}
}

func TestResolveSessionResolverFromEnvSkipsNonCanonical(t *testing.T) {
	signer := sessionTestSigner(t, "env")
	good := signer.Address()
	upper := strings.ToUpper(good)
	registry := map[string]map[string]string{
		"node-key": {"address": good, "chain_id": sessionTestChain},
		"bad-case": {"address": upper, "chain_id": sessionTestChain},
		"bad-junk": {"address": "not-an-address", "chain_id": sessionTestChain},
		"no-chain": {"address": good, "chain_id": ""},
	}
	raw, err := json.Marshal(registry)
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("KNIRV_DVE_SESSION_KEYS_JSON", string(raw))
	resolver := ResolveSessionResolverFromEnv()
	if resolver == nil {
		t.Fatal("resolver is nil with a valid entry")
	}
	key, ok := resolver("node-key")
	if !ok || key.Address != good || key.ChainID != sessionTestChain {
		t.Fatalf("node-key -> (%+v, %v), want the canonical registry entry", key, ok)
	}
	for _, keyID := range []string{"bad-case", "bad-junk", "no-chain"} {
		if _, ok := resolver(keyID); ok {
			t.Fatalf("%s was accepted; it must be skipped", keyID)
		}
	}
	t.Setenv("KNIRV_DVE_SESSION_KEYS_JSON", "")
	if ResolveSessionResolverFromEnv() != nil {
		t.Fatal("unset registry gave a resolver (must fail closed)")
	}
}
