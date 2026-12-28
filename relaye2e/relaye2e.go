// Package relaye2e is the Go mirror of the Rust core's relay end-to-end crypto (core/src/relay_e2e.rs,
// T-669, OQ-1284 option B, owner rule 2026-12-28: the Rust core is the source of truth). Every function
// calls one operation of the core's binding surface through Executor (the knirv.Client Execute method).
// No crypto is implemented here. Vectors: testvectors/relaye2e/relay_e2e_v1.json.
package relaye2e

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
)

// Executor runs one binding operation. *knirv.Client satisfies it.
type Executor interface {
	Execute(ctx context.Context, action string, payload []byte) ([]byte, error)
}

// Binding operation names (core/src/bindings/ops.rs).
const (
	opKeypair      = "relay_e2e.keypair"
	opSharedSecret = "relay_e2e.shared_secret"
	opDeriveKeys   = "relay_e2e.derive_keys"
	opSeal         = "relay_e2e.seal"
	opOpen         = "relay_e2e.open"
	opPin          = "relay_e2e.pin_peer_key"
)

func call(ctx context.Context, ex Executor, op string, payload map[string]any, out any) error {
	raw, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("relay e2e: encode %s: %w", op, err)
	}
	resp, err := ex.Execute(ctx, op, raw)
	if err != nil {
		return err
	}
	return json.Unmarshal(resp, out)
}

func decodeHex(field, s string) ([]byte, error) {
	b, err := hex.DecodeString(s)
	if err != nil {
		return nil, fmt.Errorf("relay e2e: %s is not hex: %w", field, err)
	}
	return b, nil
}

// Keypair returns the X25519 public key for a 32-byte private key. The caller supplies privateKey from its
// own CSPRNG; the core derives the public key and never generates randomness.
func Keypair(ctx context.Context, ex Executor, privateKey []byte) ([]byte, error) {
	var out struct {
		PublicKey string `json:"public_key"`
	}
	if err := call(ctx, ex, opKeypair, map[string]any{"private_key": hex.EncodeToString(privateKey)}, &out); err != nil {
		return nil, err
	}
	return decodeHex("public_key", out.PublicKey)
}

// SharedSecret is the X25519 shared secret of my private key and the peer's public key.
func SharedSecret(ctx context.Context, ex Executor, myPrivate, peerPublic []byte) ([]byte, error) {
	var out struct {
		SharedSecret string `json:"shared_secret"`
	}
	if err := call(ctx, ex, opSharedSecret, map[string]any{
		"my_private": hex.EncodeToString(myPrivate), "peer_public": hex.EncodeToString(peerPublic),
	}, &out); err != nil {
		return nil, err
	}
	return decodeHex("shared_secret", out.SharedSecret)
}

// DirectionKeys are the two AES-256 keys of one pairing.
type DirectionKeys struct {
	CliToCtrl []byte
	CtrlToCli []byte
}

// DeriveDirectionKeys derives both per-direction keys from the shared secret.
func DeriveDirectionKeys(ctx context.Context, ex Executor, secret []byte, pairingID string) (DirectionKeys, error) {
	var out struct {
		CliToCtrl string `json:"cli_to_ctrl"`
		CtrlToCli string `json:"ctrl_to_cli"`
	}
	if err := call(ctx, ex, opDeriveKeys, map[string]any{"shared_secret": hex.EncodeToString(secret), "pairing_id": pairingID}, &out); err != nil {
		return DirectionKeys{}, err
	}
	a, err := decodeHex("cli_to_ctrl", out.CliToCtrl)
	if err != nil {
		return DirectionKeys{}, err
	}
	b, err := decodeHex("ctrl_to_cli", out.CtrlToCli)
	if err != nil {
		return DirectionKeys{}, err
	}
	return DirectionKeys{CliToCtrl: a, CtrlToCli: b}, nil
}

// SealFrame encrypts one frame: ciphertext || 16-byte tag. Never reuse (key, seq).
func SealFrame(ctx context.Context, ex Executor, key []byte, pairingID, capability string, seq uint64, plaintext []byte) ([]byte, error) {
	var out struct {
		Ciphertext string `json:"ciphertext"`
	}
	if err := call(ctx, ex, opSeal, map[string]any{
		"key": hex.EncodeToString(key), "pairing_id": pairingID, "capability": capability, "seq": seq, "plaintext": hex.EncodeToString(plaintext),
	}, &out); err != nil {
		return nil, err
	}
	return decodeHex("ciphertext", out.Ciphertext)
}

// OpenFrame authenticates and decrypts one frame. Any failure returns an error.
func OpenFrame(ctx context.Context, ex Executor, key []byte, pairingID, capability string, seq uint64, ciphertext []byte) ([]byte, error) {
	var out struct {
		Plaintext string `json:"plaintext"`
	}
	if err := call(ctx, ex, opOpen, map[string]any{
		"key": hex.EncodeToString(key), "pairing_id": pairingID, "capability": capability, "seq": seq, "ciphertext": hex.EncodeToString(ciphertext),
	}, &out); err != nil {
		return nil, err
	}
	return decodeHex("plaintext", out.Plaintext)
}

// PinPeerKey pins the peer's e2e public key per pairing. pins is owned by the caller and is updated
// in place on accept. A non-nil error is a refusal; pins is then unchanged.
func PinPeerKey(ctx context.Context, ex Executor, pins map[string][]byte, pairingID string, incomingKey []byte, signatureValid *bool) error {
	wire := make(map[string]string, len(pins))
	for k, v := range pins {
		wire[k] = hex.EncodeToString(v)
	}
	payload := map[string]any{"pins": wire, "pairing_id": pairingID, "incoming_e2e_public_key": hex.EncodeToString(incomingKey)}
	if signatureValid != nil {
		payload["signature_valid"] = *signatureValid
	}
	var out struct {
		Pins map[string]string `json:"pins"`
	}
	if err := call(ctx, ex, opPin, payload, &out); err != nil {
		return err
	}
	for k, v := range out.Pins {
		b, err := decodeHex("pin", v)
		if err != nil {
			return err
		}
		pins[k] = b
	}
	return nil
}
