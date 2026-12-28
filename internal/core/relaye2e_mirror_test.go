package core_test

// T-669 mirror test: the Go side must give the Rust core's results on the shared vectors
// (testvectors/relaye2e/relay_e2e_v1.json, read from the parent KNIRVSDK repo: accepted cross-repo read).
// Lives in internal/core so the test binary carries the test-only digest seam (seam_test.go).
// Needs a knirv_core.wasm that contains the relay_e2e.* operations (gate builds it into the gate tree only).

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	knirv "github.com/guiperry/knirv-sdk-go"
	"github.com/guiperry/knirv-sdk-go/relaye2e"
)

type vectorFile struct {
	Schema  string           `json:"schema"`
	Vectors []map[string]any `json:"vectors"`
	Swaps   relaySwaps       `json:"relay_swaps_key"`
}

type relaySwaps struct {
	Cases []pinCase `json:"cases"`
}

type pinCase struct {
	Name           string            `json:"name"`
	PairingID      string            `json:"pairing_id"`
	IncomingKey    string            `json:"incoming_e2e_public_key"`
	SignatureValid *bool             `json:"signature_valid"`
	PinsBefore     map[string]string `json:"pins_before"`
	Expect         string            `json:"expect"`
	PinsAfter      map[string]string `json:"pins_after"`
}

func loadFile(t *testing.T) vectorFile {
	t.Helper()
	path := filepath.Join("..", "..", "..", "testvectors", "relaye2e", "relay_e2e_v1.json")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("relaye2e: shared vectors missing at %s (needs parent KNIRVSDK/testvectors; the gate copies it): %v", path, err)
	}
	var f vectorFile
	if err := json.Unmarshal(raw, &f); err != nil {
		t.Fatalf("parse vectors: %v", err)
	}
	if f.Schema != "knirv.relay.e2e.v1" {
		t.Fatalf("schema = %q", f.Schema)
	}
	return f
}

func byName(t *testing.T, f vectorFile, name string) map[string]any {
	t.Helper()
	for _, v := range f.Vectors {
		if v["name"] == name {
			return v
		}
	}
	t.Fatalf("vector %s missing", name)
	return nil
}

func h(t *testing.T, v map[string]any, field string) []byte {
	t.Helper()
	s, ok := v[field].(string)
	if !ok {
		t.Fatalf("vector %v: missing %s", v["name"], field)
	}
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatalf("hex %s: %v", field, err)
	}
	return b
}

func seqOf(v map[string]any) uint64 { return uint64(v["seq"].(float64)) }

func TestKeyAgreementMatchesVector(t *testing.T) {
	ctx, ex := context.Background(), knirv.NewClient()
	v := byName(t, loadFile(t), "kex")
	ab, err := relaye2e.SharedSecret(ctx, ex, h(t, v, "alice_priv"), h(t, v, "bob_pub"))
	if err != nil {
		t.Fatal(err)
	}
	ba, err := relaye2e.SharedSecret(ctx, ex, h(t, v, "bob_priv"), h(t, v, "alice_pub"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(ab, h(t, v, "shared_secret")) || !bytes.Equal(ba, ab) {
		t.Fatal("shared secret mismatch")
	}
}

func TestKeypairMatchesVector(t *testing.T) {
	ctx, ex := context.Background(), knirv.NewClient()
	v := byName(t, loadFile(t), "keypair")
	pub, err := relaye2e.Keypair(ctx, ex, h(t, v, "private_key"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(pub, h(t, v, "public_key")) {
		t.Fatal("keypair public key mismatch")
	}
}

func TestDeriveAndSealOpenMatchVectors(t *testing.T) {
	ctx, ex := context.Background(), knirv.NewClient()
	f := loadFile(t)
	kdf := byName(t, f, "kdf")
	keys, err := relaye2e.DeriveDirectionKeys(ctx, ex, h(t, kdf, "shared_secret"), kdf["pairing_id"].(string))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(keys.CliToCtrl, h(t, kdf, "cli_to_ctrl_key")) || !bytes.Equal(keys.CtrlToCli, h(t, kdf, "ctrl_to_cli_key")) {
		t.Fatal("direction keys differ from vector")
	}
	rt := byName(t, f, "seal_open_roundtrip")
	ct, err := relaye2e.SealFrame(ctx, ex, h(t, rt, "key"), rt["pairing_id"].(string), rt["capability"].(string), seqOf(rt), h(t, rt, "plaintext"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(ct, h(t, rt, "ciphertext")) {
		t.Fatal("seal must match the vector byte for byte")
	}
	pt, err := relaye2e.OpenFrame(ctx, ex, h(t, rt, "key"), rt["pairing_id"].(string), rt["capability"].(string), seqOf(rt), ct)
	if err != nil || !bytes.Equal(pt, h(t, rt, "plaintext")) {
		t.Fatalf("roundtrip open: %v", err)
	}
}

func TestFailurePathsAndRelayCannotDecrypt(t *testing.T) {
	ctx, ex := context.Background(), knirv.NewClient()
	f := loadFile(t)
	for _, name := range []string{"tamper_ciphertext", "wrong_key", "replay_seq", "aad_mismatch_capability", "aad_mismatch_pairing"} {
		v := byName(t, f, name)
		if _, err := relaye2e.OpenFrame(ctx, ex, h(t, v, "key"), v["pairing_id"].(string), v["capability"].(string), seqOf(v), h(t, v, "ciphertext")); err == nil {
			t.Fatalf("%s: frame opened, must fail", name)
		}
	}
	rc := byName(t, f, "relay_cannot_decrypt")
	for _, k := range rc["attempt_keys"].([]any) {
		kb, _ := hex.DecodeString(k.(string))
		if _, err := relaye2e.OpenFrame(ctx, ex, kb, rc["pairing_id"].(string), rc["capability"].(string), seqOf(rc), h(t, rc, "ciphertext")); err == nil {
			t.Fatal("relay-derivable key opened the frame")
		}
	}
}

func TestPinPeerKeyCases(t *testing.T) {
	ctx, ex := context.Background(), knirv.NewClient()
	for _, c := range loadFile(t).Swaps.Cases {
		pins := map[string][]byte{}
		for k, v := range c.PinsBefore {
			pins[k], _ = hex.DecodeString(v)
		}
		key, _ := hex.DecodeString(c.IncomingKey)
		err := relaye2e.PinPeerKey(ctx, ex, pins, c.PairingID, key, c.SignatureValid)
		switch c.Expect {
		case "accept":
			if err != nil {
				t.Fatalf("%s: refused: %v", c.Name, err)
			}
		case "refuse":
			if err == nil {
				t.Fatalf("%s: accepted, must refuse", c.Name)
			}
		}
		if len(pins) != len(c.PinsAfter) {
			t.Fatalf("%s: pins after = %d entries, want %d", c.Name, len(pins), len(c.PinsAfter))
		}
		for k, want := range c.PinsAfter {
			if got := hex.EncodeToString(pins[k]); got != want {
				t.Fatalf("%s: pin %s = %s, want %s", c.Name, k, got, want)
			}
		}
	}
}
