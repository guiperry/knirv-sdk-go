package core

// Test-only digest seam (T-669, OQ-1308 rev7). Production keeps Digest as the only pin.
// When KNIRV_SDK_TEST_DIST is set, the test binary accepts the core staged there
// (<dir>/<Version>/knirv_core.wasm) instead of the release digest. Nothing outside
// _test.go files can change expectedDigest.

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"
)

func init() {
	dir := os.Getenv("KNIRV_SDK_TEST_DIST")
	if dir == "" {
		return
	}
	b, err := os.ReadFile(filepath.Join(dir, Version, "knirv_core.wasm"))
	if err != nil {
		return // coreBytes/Load report the missing file
	}
	sum := sha256.Sum256(b)
	expectedDigest = hex.EncodeToString(sum[:])
}

// The production pin is unchanged by the seam.
func TestProductionDigestPinUnchanged(t *testing.T) {
	const want = "73964bd6e5d263fd1e07cedbf1968bbaec079861f35902179778c48d891c1cce"
	if Digest != want {
		t.Fatalf("Digest = %s, want the released pin", Digest)
	}
}

// Negative: bytes that are not the seam's core are still refused.
func TestSeamStillRejectsOtherBytes(t *testing.T) {
	if err := verify([]byte("not the core")); err == nil {
		t.Fatal("verify accepted bytes that are not the staged core")
	}
}
