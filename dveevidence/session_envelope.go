package dveevidence

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"time"

	knirvsigning "github.com/guiperry/knirv-sdk-go/signing"
)

// SessionEnvelopeAlgorithm names the SDK envelope convention for DVE evidence
// signatures (DVE_Connection.md D6a step 2). The signature value is the base64
// JSON of a knirvsigning.SignedMessage: domain knirv.dve, purpose
// evidence-bundle, signed with a dedicated secp256k1 session key.
const SessionEnvelopeAlgorithm = "knirv-secp256k1-envelope-v1"

// sessionEnvelopeTTL bounds the validity window of an envelope at signing time.
const sessionEnvelopeTTL = 24 * time.Hour

// SessionKey is the registered identity a session key id resolves to: the bech32
// SDK address the key signs for and the chain its messages must name.
type SessionKey struct {
	Address string `json:"address"`
	ChainID string `json:"chain_id"`
}

// SessionResolver maps a signature key id to its registered session key.
type SessionResolver func(keyID string) (SessionKey, bool)

// ResolverFromSessionKeys adapts a static session-key registry to the verifier.
func ResolverFromSessionKeys(keys map[string]SessionKey) SessionResolver {
	return func(keyID string) (SessionKey, bool) {
		key, ok := keys[keyID]
		return key, ok
	}
}

// SignEnvelope attaches an SDK-envelope signature to the bundle through signer.
// The signer is a knirvsigning.RemoteSigner, so no raw private key is held here
// (D6a). keyID is the registry entry the verifier resolves; chainID must match
// the registry entry's chain. A nil signer is refused and leaves the bundle
// unchanged after the prior signature is cleared, so a failed sign never reuses
// stale signature material. The validity window is [now, now+TTL].
func SignEnvelope(ctx context.Context, signer knirvsigning.RemoteSigner, keyID, chainID string, b *Bundle, now time.Time) error {
	if b == nil {
		return &VerifyError{Code: "signer", Message: "bundle is nil"}
	}
	if signer == nil {
		return &VerifyError{Code: "signer", Message: "signer not configured"}
	}
	if keyID == "" || chainID == "" {
		return &VerifyError{Code: "signer", Message: "session key id and chain id are required"}
	}
	b.Signature = nil
	payload, err := SigningMessage(b)
	if err != nil {
		return err
	}
	nonce, err := sessionNonce()
	if err != nil {
		return err
	}
	signed, err := signer.SignMessage(ctx, knirvsigning.MessageEnvelope{
		SchemaVersion: knirvsigning.MessageSchemaVersion,
		Domain:        knirvsigning.DveDomain,
		Purpose:       knirvsigning.PurposeDveEvidenceBundle,
		ChainID:       chainID,
		Nonce:         nonce,
		IssuedAtUnix:  now.Unix(),
		ExpiresAtUnix: now.Add(sessionEnvelopeTTL).Unix(),
		Payload:       payload,
	})
	if err != nil {
		return err
	}
	wire, err := json.Marshal(signed)
	if err != nil {
		return err
	}
	b.Signature = &Signature{
		KeyID:     keyID,
		Algorithm: SessionEnvelopeAlgorithm,
		Value:     base64.StdEncoding.EncodeToString(wire),
	}
	return nil
}

// VerifySessionSignature checks an SDK-envelope bundle signature. The key id must
// resolve to a registered session key, the envelope must name that address, and
// the envelope must verify over the bundle's signing claim for the key's chain.
//
// Archival (D6a step 9, Q-C a, SUP ruling 2026-12-21): the validity window is
// evaluated at the envelope's own IssuedAtUnix, so a bundle verifies after its
// expiry. Freshness is therefore NOT enforced at verification time.
//
// A nil resolver or an absent signature is unverified, not an error, matching
// VerifySignature.
func VerifySessionSignature(b *Bundle, resolver SessionResolver) (bool, error) {
	if b == nil || b.Signature == nil {
		return false, nil
	}
	if b.Signature.Algorithm != SessionEnvelopeAlgorithm {
		return false, &VerifyError{Code: "signature", Message: "unsupported algorithm " + b.Signature.Algorithm}
	}
	if resolver == nil {
		return false, nil
	}
	key, ok := resolver(b.Signature.KeyID)
	if !ok {
		return false, &VerifyError{Code: "signature", Message: "unknown signing key " + b.Signature.KeyID}
	}
	wire, err := base64.StdEncoding.DecodeString(b.Signature.Value)
	if err != nil {
		return false, &VerifyError{Code: "signature", Message: "malformed signature encoding"}
	}
	var signed knirvsigning.SignedMessage
	if err := json.Unmarshal(wire, &signed); err != nil {
		return false, &VerifyError{Code: "signature", Message: "malformed session envelope"}
	}
	if signed.Address != key.Address {
		return false, &VerifyError{Code: "signature", Message: "session envelope address does not match signing key " + b.Signature.KeyID}
	}
	fields, err := knirvsigning.ParseMessageEnvelope(signed.Envelope)
	if err != nil {
		return false, &VerifyError{Code: "signature", Message: "session envelope: " + err.Error()}
	}
	payload, err := SigningMessage(b)
	if err != nil {
		return false, err
	}
	archivalNow := time.Unix(fields.IssuedAtUnix, 0)
	if err := knirvsigning.VerifyMessagePayload(signed, knirvsigning.DveDomain, knirvsigning.PurposeDveEvidenceBundle, key.ChainID, payload, archivalNow); err != nil {
		return false, &VerifyError{Code: "signature", Message: err.Error()}
	}
	return true, nil
}

func sessionNonce() (string, error) {
	raw := make([]byte, 16)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	return hex.EncodeToString(raw), nil
}
