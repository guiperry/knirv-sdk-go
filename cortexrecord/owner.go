package cortexrecord

import (
	"errors"
	"fmt"
)

const (
	// KeyFormatSecp256k1 is the registry key format label for secp256k1 keys.
	KeyFormatSecp256k1 = "secp256k1"
	// KeyFormatMLDSA is the registry key format label for ML-DSA keys, which
	// the grant verifier refuses (no Go verification path).
	KeyFormatMLDSA = "ML-DSA"
	// PublicKeyAlgSecp256k1 is the registered algorithm of a secp256k1 key.
	PublicKeyAlgSecp256k1 = "secp256k1"

	secp256k1PublicKeyLen = 33
)

var (
	// ErrOwnerNotRegistered is wrapped by an OwnerKeySource that does not know
	// the owner Cortex.
	ErrOwnerNotRegistered = errors.New("cortex: owner not registered")
	// ErrOwnerNotActive is wrapped by an OwnerKeySource that knows the owner but
	// refuses it (revoked, suspended, or a key format that is not allowed).
	ErrOwnerNotActive = errors.New("cortex: owner not active")
)

// OwnerKey is the registered master key of one ACTIVE owner Cortex.
type OwnerKey struct {
	KeyFormat    string
	PublicKeyAlg string
	PublicKey    []byte
}

// OwnerKeySource resolves an owner Cortex to its registered master key. It is
// the trust anchor of every grant and it is never the request: an
// implementation reads a registry (the backend) or asks the backend over its
// internal route (KNIRVSERVER), and it MUST return an error for an unknown,
// revoked, suspended or unreachable owner. The verifier treats every error as a
// refusal.
type OwnerKeySource interface {
	OwnerKey(ownerCortexID string) (OwnerKey, error)
}

// resolveOwner calls the source and keeps its error classification. A source
// that wraps ErrOwnerNotRegistered or ErrOwnerNotActive keeps that message;
// any other error is reported as an unavailable key. The caller refuses.
func resolveOwner(src OwnerKeySource, ownerCortexID string) (OwnerKey, error) {
	if src == nil {
		return OwnerKey{}, ErrRecordWriteNotConfigured
	}
	key, err := src.OwnerKey(ownerCortexID)
	if err != nil {
		if errors.Is(err, ErrOwnerNotRegistered) || errors.Is(err, ErrOwnerNotActive) {
			return OwnerKey{}, err
		}
		return OwnerKey{}, fmt.Errorf("cortex: owner key unavailable: %w", err)
	}
	return key, nil
}

// validSecp256k1Key reports whether pub is a 33-byte compressed secp256k1
// point encoding (the shape the registry accepts for this format).
func validSecp256k1Key(pub []byte) error {
	if len(pub) != secp256k1PublicKeyLen || (pub[0] != 0x02 && pub[0] != 0x03) {
		return errors.New("cortex: secp256k1 public key must be 33-byte compressed")
	}
	return nil
}
