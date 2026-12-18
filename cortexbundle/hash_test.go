package cortexbundle

import (
	"encoding/hex"
	"testing"
)

// TestHashHexMatchesSHA256 pins one known SHA-256 so the core op is the real
// primitive, not a stand-in.
func TestHashHexMatchesSHA256(t *testing.T) {
	got, err := hashHex([]byte("abc"))
	if err != nil {
		t.Fatalf("hash: %v", err)
	}
	const want = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
	if got != want {
		t.Fatalf("hash = %s, want %s", got, want)
	}
}

// TestCortexIDMatchesCLI pins the CLI derivation "cortex-" +
// hex(sha256(pub)[:16]) (cmd/cortex/cortex.go) for the secp256k1 generator key.
func TestCortexIDMatchesCLI(t *testing.T) {
	pub, err := hex.DecodeString("0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798")
	if err != nil {
		t.Fatalf("decode pubkey: %v", err)
	}
	got, err := CortexID(pub)
	if err != nil {
		t.Fatalf("cortex id: %v", err)
	}
	const want = "cortex-0f715baf5d4c2ed329785cef29e562f7"
	if got != want {
		t.Fatalf("cortex id = %s, want %s", got, want)
	}
}
