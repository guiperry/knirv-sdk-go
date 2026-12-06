package signing

import (
	"bytes"
	"encoding/base64"
	"math/big"
	"testing"
	"time"
)

func testKey() []byte {
	key, _ := base64.StdEncoding.DecodeString("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAE=")
	return key
}

func TestSignModeDirectTransactionIsDeterministicAndVerifiable(t *testing.T) {
	req := SignRequest{
		Action:  Action{Action: "transfer", Sender: "knirv1sender", Recipient: "knirv1recipient", Amount: 42, Payload: []byte(`{"memo":"hello"}`), TimestampUnix: 1_750_000_000},
		ChainID: "knirv-testnet-1", AccountNumber: 7, Sequence: 9,
		Fee: Fee{Denom: "unrn", Amount: "3", GasLimit: 200_000},
	}
	first, err := SignTransaction(testKey(), req)
	if err != nil {
		t.Fatal(err)
	}
	second, err := SignTransaction(testKey(), req)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(first.Signatures[0], second.Signatures[0]) {
		t.Fatal("RFC6979 signature is not deterministic")
	}
	if first.Address != "knirv1w508d6qejxtdg4y5r3zarvary0c5xw7kaqx36e" {
		t.Fatalf("address = %s", first.Address)
	}
	if err := VerifyTransaction(first, req.ChainID, req.AccountNumber); err != nil {
		t.Fatalf("verify: %v", err)
	}

	tampered := first
	tampered.BodyBytes = append([]byte(nil), first.BodyBytes...)
	tampered.BodyBytes[len(tampered.BodyBytes)-1] ^= 1
	if err := VerifyTransaction(tampered, req.ChainID, req.AccountNumber); err == nil {
		t.Fatal("tampered transaction verified")
	}
}

func TestDomainSeparatedMessage(t *testing.T) {
	now := time.Unix(1_750_000_000, 0)
	envelope := MessageEnvelope{
		Domain: "knirv.controller", Purpose: "cli-sign", ChainID: "knirv-testnet-1",
		Nonce: "request-123", IssuedAtUnix: now.Unix(), ExpiresAtUnix: now.Add(5 * time.Minute).Unix(), Payload: []byte("approve transfer"),
	}
	signed, err := SignMessage(testKey(), envelope)
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyMessage(signed, envelope.Domain, envelope.Purpose, envelope.ChainID, envelope.Nonce, now); err != nil {
		t.Fatal(err)
	}
	if err := VerifyMessage(signed, envelope.Domain, "login", envelope.ChainID, envelope.Nonce, now); err == nil {
		t.Fatal("cross-purpose replay verified")
	}
	if err := VerifyMessage(signed, envelope.Domain, envelope.Purpose, envelope.ChainID, envelope.Nonce, now.Add(10*time.Minute)); err == nil {
		t.Fatal("expired message verified")
	}
}

func TestWireRoundTrip(t *testing.T) {
	tx, err := SignTransaction(testKey(), SignRequest{Action: Action{Action: "noop", Sender: "knirv1sender", TimestampUnix: 1}, ChainID: "dev"})
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := ParseWire(tx.Wire())
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(parsed.BodyBytes, tx.BodyBytes) || !bytes.Equal(parsed.Signatures[0], tx.Signatures[0]) {
		t.Fatal("wire round trip changed transaction")
	}
}

// TestVerifyMessageAtIssueRejectsHighS covers the U22 archival verify wrapper's
// low-S pre-check (behaviour 5). It must reject a high-S (s > n/2) signature
// before any core binding is reached, so it holds even though the shipped wasm
// has not yet been rebuilt with signing.verify_message_at_issue. The positive
// and expired-now cases are exercised by the TS suite once the wasm is rebuilt.
func TestVerifyMessageAtIssueRejectsHighS(t *testing.T) {
	now := time.Unix(1_750_000_000, 0)
	envelope := MessageEnvelope{
		Domain: "knirv.controller", Purpose: "cli-sign", ChainID: "knirv-testnet-1",
		Nonce: "at-issue-lows", IssuedAtUnix: now.Unix(), ExpiresAtUnix: now.Add(5 * time.Minute).Unix(), Payload: []byte("approve"),
	}
	signed, err := SignMessage(testKey(), envelope)
	if err != nil {
		t.Fatal(err)
	}
	// Flip the signature to its high-S twin (s' = n - s) using the same group
	// order the wrapper checks against.
	if len(signed.Signature) == 64 {
		s := new(big.Int).SetBytes(signed.Signature[32:])
		order, _ := new(big.Int).SetString("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141", 16)
		s.Sub(order, s)
		hi := s.Bytes()
		for len(hi) < 32 {
			hi = append([]byte{0}, hi...)
		}
		highSig := make([]byte, 64)
		copy(highSig[:32], signed.Signature[:32])
		copy(highSig[32:], hi)
		signed.Signature = highSig
	}
	if err := VerifyMessageAtIssue(signed, envelope.Domain, envelope.Purpose, envelope.ChainID, envelope.Nonce); err == nil {
		t.Fatal("expected low-S rejection before the core binding is reached")
	}
}
