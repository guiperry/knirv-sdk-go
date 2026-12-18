package cortexbundle

import (
	"bytes"
	"time"

	knirvsigning "github.com/guiperry/knirv-sdk-go/signing"
)

// VerifyOptions controls Verify.
type VerifyOptions struct {
	// Now is the reference time for the envelope validity window.
	Now time.Time
	// ChainID is the expected chain. Required unless AnyChain is set.
	ChainID string
	// AnyChain skips the chain equality check for deliberate cross-network
	// sharing.
	AnyChain bool
	// PinnedSender, when set, must equal the manifest sender Cortex id or
	// address. Both derive from the same key (checkSenderBinding), so the two
	// forms cannot disagree.
	PinnedSender string
}

// Verify reads one bundle file and returns it only when every check passes:
// the file is within the read cap and byte-canonical, the schema and manifest
// shape are valid, the signature key is bound to the manifest sender, the
// manifest signature verifies at opts.Now, the envelope matches the manifest
// nonce and window, the carried records equal the manifest set and each
// record's plaintext hash and length match. With opts.PinnedSender the sender
// must match the pin. Any failure returns one error and no bundle; nothing is
// partially trusted.
func Verify(fileBytes []byte, opts VerifyOptions) (Bundle, error) {
	var zero Bundle
	if opts.Now.IsZero() {
		return zero, errf(CodeEnvelope, "now is required")
	}
	if len(fileBytes) > MaxBundleFileBytes {
		return zero, errf(CodeRead, "bundle file is %d bytes, limit %d", len(fileBytes), MaxBundleFileBytes)
	}
	b, err := Decode(fileBytes)
	if err != nil {
		return zero, err
	}
	if b.Schema != SchemaVersion {
		return zero, errf(CodeSchema, "schema %q is not %q", b.Schema, SchemaVersion)
	}
	m := b.Manifest
	if !opts.AnyChain {
		if opts.ChainID == "" {
			return zero, errf(CodeChain, "expected chain id is required")
		}
		if m.ChainID != opts.ChainID {
			return zero, errf(CodeChain, "bundle chain %q is not %q", m.ChainID, opts.ChainID)
		}
	}
	if err := validateManifestShape(m); err != nil {
		return zero, err
	}
	decoded, err := validateRecordsShape(b.Records)
	if err != nil {
		return zero, err
	}
	pub, err := checkSenderBinding(m, b.Signature)
	if err != nil {
		return zero, err
	}
	envelopeBytes, err := strictBase64("signature.envelope", b.Signature.Envelope)
	if err != nil {
		return zero, err
	}
	signatureBytes, err := strictBase64("signature.signature", b.Signature.Signature)
	if err != nil {
		return zero, err
	}
	manifestBytes, err := EncodeManifest(m)
	if err != nil {
		return zero, err
	}
	signed := knirvsigning.SignedMessage{
		Envelope:  envelopeBytes,
		Signature: signatureBytes,
		PublicKey: pub,
		Address:   b.Signature.Address,
	}
	err = knirvsigning.VerifyMessagePayload(signed, knirvsigning.CortexDomain, PurposeRecordBundle, m.ChainID, manifestBytes, opts.Now)
	if err != nil {
		return zero, errf(CodeSignature, "manifest signature: %v", err)
	}
	env, err := knirvsigning.ParseMessageEnvelope(envelopeBytes)
	if err != nil {
		return zero, errf(CodeEnvelope, "parse envelope: %v", err)
	}
	if env.Nonce != m.BundleID {
		return zero, errf(CodeEnvelope, "envelope nonce is not the bundle id")
	}
	if env.IssuedAtUnix != m.CreatedAtUnix || env.ExpiresAtUnix != m.ExpiresAtUnix {
		return zero, errf(CodeEnvelope, "envelope window is not the manifest window")
	}
	if err := checkSetEquality(m, b.Records); err != nil {
		return zero, err
	}
	if err := checkRecordHashes(m, b.Records, decoded); err != nil {
		return zero, err
	}
	if opts.PinnedSender != "" {
		if opts.PinnedSender != m.SenderCortexID && opts.PinnedSender != m.SenderAddress {
			return zero, errf(CodePin, "sender %q does not match pin %q", m.SenderCortexID, opts.PinnedSender)
		}
	}
	return *b, nil
}

// checkSenderBinding requires the signature key, its address and the sender
// Cortex id to be one identity, all derived from the signature public key.
func checkSenderBinding(m Manifest, sig Signature) ([]byte, error) {
	pub, err := strictBase64("signature.public_key", sig.PublicKey)
	if err != nil {
		return nil, err
	}
	if len(pub) != compressedPubKeyLen {
		return nil, errf(CodeSender, "signature public key is %d bytes, want %d", len(pub), compressedPubKeyLen)
	}
	wantPub, err := lowerHex("sender_public_key", m.SenderPublicKey)
	if err != nil {
		return nil, err
	}
	derived, err := knirvsigning.Address(pub, AddressPrefix)
	if err != nil {
		return nil, errf(CodeSender, "derive sender address: %v", err)
	}
	cortexID, err := CortexID(pub)
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(pub, wantPub) ||
		sig.Address != m.SenderAddress ||
		sig.Address != derived ||
		m.SenderCortexID != cortexID {
		return nil, errf(CodeSender, "signature key does not match the manifest sender")
	}
	return pub, nil
}
