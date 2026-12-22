package dveevidence

import (
	"context"
	"testing"
	"time"

	knirvsigning "github.com/guiperry/knirv-sdk-go/signing"
)

func TestEventBundleRootIsCoveredByBundleSignature(t *testing.T) {
	key := make([]byte, 32)
	for i := range key {
		key[i] = 9
	}
	signer, err := knirvsigning.NewLocalSigner(key)
	if err != nil {
		t.Fatal(err)
	}
	bundle := &Bundle{
		SchemaVersion: SchemaVersion, SessionID: "session", DVEID: "dve", UserID: "user", ProjectID: "project",
		WorkspaceBaseHash: "sha256:base", WorkspaceFinalHash: "sha256:final", EventBundleRoot: "sha256:event",
	}
	if err := SignEnvelope(context.Background(), signer, "event-root-key", sessionTestChain, bundle, time.Unix(1_800_000_000, 0)); err != nil {
		t.Fatal(err)
	}
	bundle.EventBundleRoot = "sha256:tampered"
	resolver := ResolverFromSessionKeys(map[string]SessionKey{"event-root-key": {Address: signer.Address(), ChainID: sessionTestChain}})
	if ok, _ := VerifySessionSignature(bundle, resolver); ok {
		t.Fatal("signature accepted a tampered event_bundle_root")
	}
}

func TestConfiguredSignatureWithoutResolvableKeyIsRejected(t *testing.T) {
	bundle := &Bundle{
		SchemaVersion: SchemaVersion, SessionID: "session", DVEID: "dve",
		WorkspaceBaseHash: "sha256:base", WorkspaceFinalHash: "sha256:final",
		Signature: &Signature{KeyID: "missing", Algorithm: AlgorithmEd25519, Value: "AAAA"},
	}
	report, err := VerifyBundle(bundle, VerifyOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if report.Status != StatusRejected || report.TrustLevel != TrustUnsupervised {
		t.Fatalf("report = %+v", report)
	}
}
