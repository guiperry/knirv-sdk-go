package main

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/guiperry/knirv-sdk-go/replication"
	"github.com/guiperry/knirv-sdk-go/signing"
)

// Synthetic signers from crypto/rand only; no key file is read.

const produced = int64(1_800_000_000)

var inWindow = time.Unix(produced+60, 0)

func randSigner(t *testing.T) signing.RemoteSigner {
	t.Helper()
	for i := 0; i < 8; i++ {
		priv := make([]byte, 32)
		if _, err := rand.Read(priv); err != nil {
			t.Fatal(err)
		}
		if s, err := signing.NewLocalSigner(priv); err == nil {
			return s
		}
	}
	t.Fatal("no usable random key in 8 draws")
	return nil
}

func signedHead(t *testing.T, s signing.RemoteSigner, networkID string) replication.SignedHead {
	t.Helper()
	sh, err := replication.SignHead(s, replication.Head{
		Version: replication.Version, NetworkID: networkID, OracleChainID: "knirvoracle-1",
		OwnerAddress: s.Address(), Epoch: 1, Seq: 7,
		MMRSize: 10, MMRRoot: "aa", RegistryHash: "r1", StateLogSize: 4, StateRoot: "s1",
		AuxHash: "x1", ConsensusHeight: 100, ProducedAt: produced,
	})
	if err != nil {
		t.Fatalf("SignHead: %v", err)
	}
	return sh
}

func body(t *testing.T, sh replication.SignedHead) []byte {
	t.Helper()
	b, err := json.Marshal(sh)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// A genuine root-signed head yields exactly the two constant lines, and they
// pass the SDK's own pin check.
func TestPinLinesFromVerifiedHead(t *testing.T) {
	s := randSigner(t)
	out, err := pinLines(body(t, signedHead(t, s, "knirv-testnet")), "testnet", "knirv-testnet", inWindow)
	if err != nil {
		t.Fatalf("genuine head refused: %v", err)
	}
	pubHex := hex.EncodeToString(s.PublicKey())
	for _, want := range []string{
		`rootAnchorTestnetPubKeyHex = "` + pubHex + `"`,
		`rootAnchorTestnetAddress   = "` + s.Address() + `"`,
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("pin output missing %q:\n%s", want, out)
		}
	}
	if strings.Count(out, "\n") != 3 {
		t.Fatalf("pin output must be 3 lines:\n%s", out)
	}
	if _, err := signing.ParseRootPubKeyHex(pubHex); err != nil {
		t.Fatalf("printed key does not parse: %v", err)
	}
}

// A head whose public_key is swapped for another key (owner unchanged) is
// refused: nothing is printed for a key that did not sign as the owner.
func TestPinLinesRefusesSwappedKey(t *testing.T) {
	sh := signedHead(t, randSigner(t), "knirv-testnet")
	sh.Signed.PublicKey = randSigner(t).PublicKey()
	out, err := pinLines(body(t, sh), "testnet", "knirv-testnet", inWindow)
	if !errors.Is(err, errPin) || out != "" {
		t.Fatalf("swapped public_key accepted: out=%q err=%v", out, err)
	}
}

// A head signed by a key that is not its owner_address is refused.
func TestPinLinesRefusesForeignOwner(t *testing.T) {
	root, other := randSigner(t), randSigner(t)
	sh, err := replication.SignHead(other, replication.Head{
		Version: replication.Version, NetworkID: "knirv-testnet", OracleChainID: "knirvoracle-1",
		OwnerAddress: root.Address(), Epoch: 1, Seq: 7,
		MMRSize: 10, MMRRoot: "aa", RegistryHash: "r1", StateLogSize: 4, StateRoot: "s1",
		AuxHash: "x1", ConsensusHeight: 100, ProducedAt: produced,
	})
	if err != nil {
		t.Fatalf("SignHead: %v", err)
	}
	out, err := pinLines(body(t, sh), "testnet", "knirv-testnet", inWindow)
	if !errors.Is(err, errPin) || out != "" {
		t.Fatalf("head signed by a non-owner accepted: out=%q err=%v", out, err)
	}
}

// The wrong network, a missing network id, an unknown network and an expired
// head are all refused with no output.
func TestPinLinesRefusesWrongNetworkOrStale(t *testing.T) {
	b := body(t, signedHead(t, randSigner(t), "knirv-testnet"))
	cases := []struct {
		name, network, id string
		now               time.Time
	}{
		{"network id mismatch", "testnet", "knirv-mainnet", inWindow},
		{"missing network id", "testnet", "", inWindow},
		{"development network", "development", "knirv-testnet", inWindow},
		{"production alias", "production", "knirv-testnet", inWindow},
		{"expired head", "testnet", "knirv-testnet", time.Unix(produced+int64(2*replication.HeadValidFor/time.Second), 0)},
	}
	for _, c := range cases {
		out, err := pinLines(b, c.network, c.id, c.now)
		if !errors.Is(err, errPin) || out != "" {
			t.Fatalf("%s: accepted: out=%q err=%v", c.name, out, err)
		}
	}
}

// The pin script refuses before any network read unless it is cleared, and it
// refuses an unknown network or a non-https gateway. A fake curl on PATH records
// any call; it must never run in these cases.
func TestPinScriptRefusesWithoutClearance(t *testing.T) {
	bash, err := exec.LookPath("bash")
	if err != nil {
		t.Fatalf("bash: %v", err)
	}
	script, err := filepath.Abs(filepath.Join("..", "..", "..", "..", "scripts", "pin_root_anchor.sh"))
	if err != nil {
		t.Fatal(err)
	}
	bin := t.TempDir()
	mark := filepath.Join(t.TempDir(), "curl-ran")
	if err := os.WriteFile(filepath.Join(bin, "curl"), []byte("#!/bin/sh\n: > \""+mark+"\"\nexit 7\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name, want string
		env        []string
		args       []string
	}{
		{"not cleared", "needs SUP/owner clearance", nil, []string{"testnet", "https://127.0.0.1:1", "knirv-testnet"}},
		{"cleared=0", "needs SUP/owner clearance", []string{"PIN_ROOT_ANCHOR_CLEARED=0"}, []string{"testnet", "https://127.0.0.1:1", "knirv-testnet"}},
		{"unknown network", "network must be testnet or mainnet", []string{"PIN_ROOT_ANCHOR_CLEARED=1"}, []string{"devnet", "https://127.0.0.1:1", "knirv-testnet"}},
		{"plain http", "gateway URL must be https://", []string{"PIN_ROOT_ANCHOR_CLEARED=1"}, []string{"testnet", "http://127.0.0.1:1", "knirv-testnet"}},
		{"missing args", "usage:", []string{"PIN_ROOT_ANCHOR_CLEARED=1"}, []string{"testnet"}},
	}
	for _, c := range cases {
		cmd := exec.Command(bash, append([]string{script}, c.args...)...)
		cmd.Env = append([]string{"PATH=" + bin, "HOME=" + t.TempDir()}, c.env...)
		out, err := cmd.CombinedOutput()
		var ee *exec.ExitError
		if !errors.As(err, &ee) || ee.ExitCode() != 2 {
			t.Fatalf("%s: want exit 2, got %v: %s", c.name, err, out)
		}
		if !strings.Contains(string(out), c.want) {
			t.Fatalf("%s: want %q in output: %s", c.name, c.want, out)
		}
		if _, err := os.Stat(mark); err == nil {
			t.Fatalf("%s: the script reached the network (curl ran)", c.name)
		}
	}
}
