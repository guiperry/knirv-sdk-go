package signing

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"strings"
	"testing"
)

// T-232 A1 tests. Keys are fresh crypto/rand keys; no key file is read.

func anchorKey(t *testing.T) (pubHex, addr string) {
	t.Helper()
	for i := 0; i < 8; i++ {
		priv := make([]byte, 32)
		if _, err := rand.Read(priv); err != nil {
			t.Fatal(err)
		}
		s, err := NewLocalSigner(priv)
		if err != nil {
			continue
		}
		a, err := Address(s.PublicKey(), DefaultAddressPrefix)
		if err != nil {
			t.Fatalf("address: %v", err)
		}
		return hex.EncodeToString(s.PublicKey()), a
	}
	t.Fatal("no usable random key in 8 draws")
	return "", ""
}

// withPins swaps the pin table for one test (tests in this file are not parallel).
func withPins(t *testing.T, pins map[string]rootAnchorPin) {
	t.Helper()
	saved := rootAnchorPins
	rootAnchorPins = pins
	t.Cleanup(func() { rootAnchorPins = saved })
}

// The live constants are either unpinned (both empty) or a consistent pin whose
// key hashes to its address. A bad paste fails here, before any release.
func TestRootAnchorPinMatchesAddress(t *testing.T) {
	for _, mode := range []string{RootAnchorTestnet, RootAnchorMainnet} {
		pub, err := RootAnchorPubKey(mode)
		switch {
		case errors.Is(err, ErrRootAnchorUnpinned):
			t.Logf("%s: not pinned yet", mode)
		case err != nil:
			t.Fatalf("%s: live pin is invalid: %v", mode, err)
		default:
			addr, err := RootAnchorAddress(mode)
			if err != nil {
				t.Fatalf("%s: address: %v", mode, err)
			}
			got, err := Address(pub, DefaultAddressPrefix)
			if err != nil || got != addr {
				t.Fatalf("%s: pinned key hashes to %q, pinned address %q (%v)", mode, got, addr, err)
			}
		}
	}
	// The same check on a synthetic pin: a matching pair passes, a mismatched one is refused.
	pubA, addrA := anchorKey(t)
	_, addrB := anchorKey(t)
	if _, err := checkRootAnchor(rootAnchorPin{pubA, addrA}); err != nil {
		t.Fatalf("matching synthetic pin refused: %v", err)
	}
	if _, err := checkRootAnchor(rootAnchorPin{pubA, addrB}); !errors.Is(err, ErrRootAnchorInvalid) {
		t.Fatalf("key/address mismatch accepted: got %v", err)
	}
}

// Each mode reads its own network's pin and returns that exact key.
func TestRootAnchorPubKeyRoutesToNetwork(t *testing.T) {
	tPub, tAddr := anchorKey(t)
	mPub, mAddr := anchorKey(t)
	withPins(t, map[string]rootAnchorPin{
		RootAnchorTestnet: {tPub, tAddr},
		RootAnchorMainnet: {mPub, mAddr},
	})
	cases := map[string]string{"testnet": tPub, " TestNet ": tPub, "production": mPub, "prod": mPub, "mainnet": mPub}
	for mode, want := range cases {
		got, err := RootAnchorPubKey(mode)
		if err != nil {
			t.Fatalf("mode %q: %v", mode, err)
		}
		if hex.EncodeToString(got) != want {
			t.Fatalf("mode %q: routed to the wrong network's anchor", mode)
		}
	}
	if a, err := RootAnchorAddress("testnet"); err != nil || a != tAddr {
		t.Fatalf("testnet address: got %q, %v", a, err)
	}
	// A fresh slice every call: editing one result does not change the next.
	k, _ := RootAnchorPubKey("testnet")
	k[1] ^= 0xff
	again, _ := RootAnchorPubKey("testnet")
	if bytes.Equal(k, again) {
		t.Fatal("RootAnchorPubKey returned a shared slice")
	}
}

// Modes with no anchor slot are refused, never folded onto testnet or mainnet.
func TestRootAnchorUnknownModeRefused(t *testing.T) {
	tPub, tAddr := anchorKey(t)
	withPins(t, map[string]rootAnchorPin{RootAnchorTestnet: {tPub, tAddr}, RootAnchorMainnet: {tPub, tAddr}})
	for _, mode := range []string{"development", "enterprise", "", "devnet", "test", "main-net"} {
		if _, err := RootAnchorPubKey(mode); !errors.Is(err, ErrRootAnchorNetwork) {
			t.Fatalf("mode %q: got %v, want ErrRootAnchorNetwork", mode, err)
		}
	}
}

// An empty slot is unpinned (the honest refusal); a half pin is invalid.
func TestRootAnchorUnpinnedAndHalfPinned(t *testing.T) {
	pub, addr := anchorKey(t)
	withPins(t, map[string]rootAnchorPin{
		RootAnchorTestnet: {"", ""},
		RootAnchorMainnet: {pub, ""},
	})
	if _, err := RootAnchorPubKey("testnet"); !errors.Is(err, ErrRootAnchorUnpinned) {
		t.Fatalf("empty pin: got %v, want ErrRootAnchorUnpinned", err)
	}
	if _, err := RootAnchorPubKey("mainnet"); !errors.Is(err, ErrRootAnchorInvalid) {
		t.Fatalf("key without address: got %v, want ErrRootAnchorInvalid", err)
	}
	if _, err := checkRootAnchor(rootAnchorPin{"", addr}); !errors.Is(err, ErrRootAnchorInvalid) {
		t.Fatalf("address without key: got %v, want ErrRootAnchorInvalid", err)
	}
	if _, err := RootAnchorAddress("mainnet"); !errors.Is(err, ErrRootAnchorInvalid) {
		t.Fatalf("RootAnchorAddress on a half pin: got %v", err)
	}
}

// The hex parser is strict and never echoes its input.
func TestParseRootPubKeyHexStrict(t *testing.T) {
	pub, _ := anchorKey(t)
	got, err := ParseRootPubKeyHex(pub)
	if err != nil || hex.EncodeToString(got) != pub {
		t.Fatalf("valid key refused: %v", err)
	}
	priv64 := strings.Repeat("ab", 32)
	bad := map[string]string{
		"upper-case":        strings.ToUpper(pub),
		"64-hex (priv len)": priv64,
		"0x prefix":         "0x" + pub[:64],
		"surrounding space": " " + pub[:65],
		"04 prefix":         "04" + pub[2:],
		"off curve":         "02" + strings.Repeat("ff", 32),
		"uncompressed len":  "04" + strings.Repeat("11", 64),
		"not hex":           "02" + strings.Repeat("zz", 32),
		"empty":             "",
	}
	for name, s := range bad {
		_, err := ParseRootPubKeyHex(s)
		if !errors.Is(err, ErrRootPubKeyHex) {
			t.Fatalf("%s accepted: got %v", name, err)
		}
		if s != "" && strings.Contains(err.Error(), s) {
			t.Fatalf("%s: error echoes the input", name)
		}
	}
	if _, err := checkRootAnchor(rootAnchorPin{priv64, "knirv1x"}); !errors.Is(err, ErrRootAnchorInvalid) {
		t.Fatalf("a 64-hex pinned value accepted: got %v", err)
	}
}
