package dveevidence

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"time"

	knirvsigning "github.com/guiperry/knirv-sdk-go/signing"
)

// Hosting scope (S5-1a, owner answer Q502). WORKING NAMES: HostingTier, ProofScope and
// their values are not owner-approved names (owner naming rule); rename freely,
// nothing else imports them yet.
//
// This is a different axis from the evidence-assurance TrustLevel in verify.go
// (unsupervised ... certified): that scale says how much of a bundle was verified,
// this one says WHO stands behind the proof. Do not reuse its names or its
// "trust_level" JSON key.
//
// Two tiers only (Q502): KNIRV-hosted, and everything else (self-run and third-party
// merged). A Stem's own claim never counts. The tier SOURCE is a host attestation
// signed by a KNIRV issuer key (VerifyHostAttestation). Until an issuer key exists and
// is configured, verification fails closed: every Stem is "everything else". The issuer
// key is owner-only; nothing in this package generates, stores or reads it.
//
// WIRING HARD LINES (for the future unit that mounts this; V S5-1a v2 N1, N2, N3, N4):
//  1. SIGNED BYTES (N1). The bytes an issuer signs are HostAttestationSigningBytes(body):
//     the schema tag, a zero byte, then Go's json.Marshal of HostAttestationBody. The real
//     issuer MUST call that function (or be pinned to a golden vector made from it); an
//     issuer that serialises the body any other way will never verify.
//  2. BEARER TOKEN (N2). An attestation has NO holder key or proof of possession, NO
//     revocation list and NO maximum lifetime (the issuer picks the window). Anyone who
//     copies a valid attestation for a stem can present it as that stem. The wiring MUST
//     add holder binding (bind the attestation to a key the Stem proves it holds) or keep
//     the expiry short, and MUST decide how a revoked host is cut off (short expiry or
//     rotating the issuer set).
//  3. TIER TYPE (N3). The tier is a plain string type: nothing in the type system stops a
//     caller passing a Stem's own claim to ScopeFor. The rule is DOCUMENTED, not enforced:
//     ScopeFor must only receive the result of VerifyHostAttestation (or a KNIRV-run
//     registry at bind time). The wiring unit should mint the tier in a type only that
//     code can produce.
//  4. ONE KEY, TWO PURPOSES (N4). Attestation issuers and proof signers are both resolved
//     through one IssuerResolver type. Using the same key for both purposes is an
//     owner/wiring choice and widens the blast radius of that key; prefer separate
//     issuer sets.

// HostingTier says where a Stem runs.
type HostingTier string

const (
	// HostingKnirvHosted is a Stem hosted by KNIRV, shown by a valid host attestation.
	HostingKnirvHosted HostingTier = "knirv_hosted"
	// HostingEverythingElse is every other Stem (self-run and third-party). It is the
	// value of any empty, unknown or unattested tier.
	HostingEverythingElse HostingTier = "everything_else"
)

// ProofScope says what a proof is backed by.
type ProofScope string

const (
	// ScopeKnirvBacked: KNIRV hosted the Stem and the proof is signed by a key in
	// KNIRV's trusted-issuer set.
	ScopeKnirvBacked ProofScope = "knirv_backed"
	// ScopeSelfAttested: everything else. The signer vouches only for itself.
	ScopeSelfAttested ProofScope = "self_attested"
)

// IssuerResolver is the KNIRV trusted-ISSUER key set: the keys KNIRV itself vouches
// for as issuers. It is SEPARATE from the bundle-verification resolver (KeyResolver /
// VerifyOptions.Resolver / KNIRV_DVE_PUBLIC_KEYS_JSON), which lists the keys a verifier
// can CHECK a bundle against and may legitimately include self-run or third-party keys.
// It is a distinct named type on purpose: a KeyResolver value does not compile as an
// IssuerResolver, so the general resolver cannot be passed by accident; a caller must
// convert explicitly and then owns that choice. Ed25519 only (the KeyResolver seam).
type IssuerResolver func(keyID string) (ed25519.PublicKey, bool)

// IssuerResolverFromPublicKeys adapts a static KNIRV issuer-key map. The map must hold
// ONLY KNIRV issuer keys, never the general verification keys.
func IssuerResolverFromPublicKeys(keys map[string]ed25519.PublicKey) IssuerResolver {
	return func(keyID string) (ed25519.PublicKey, bool) { pub, ok := keys[keyID]; return pub, ok }
}

// ParseHostingTier maps a string to a known tier. Only the exact string "knirv_hosted"
// is HostingKnirvHosted; an empty or unknown value (any other spelling, case, or
// whitespace) is HostingEverythingElse. Never use it to turn a Stem's own claim into
// a tier: the tier comes from VerifyHostAttestation only.
func ParseHostingTier(s string) HostingTier {
	if HostingTier(s) == HostingKnirvHosted {
		return HostingKnirvHosted
	}
	return HostingEverythingElse
}

// HostAttestationSchema tags the attestation body and domain-separates its signature.
const HostAttestationSchema = "knirv.host-attestation.v1"

// hostAttestationSkew is how far ahead of the verifier clock an attestation may be issued.
const hostAttestationSkew = time.Minute

// HostAttestationBody is what the KNIRV issuer signs: that one host runs one Stem at
// one tier, for a window. Field order is the canonical order.
type HostAttestationBody struct {
	Schema        string      `json:"schema"`
	HostID        string      `json:"host_id"`
	StemID        string      `json:"stem_id"`
	Tier          HostingTier `json:"tier"`
	IssuedAtUnix  int64       `json:"issued_at_unix"`
	ExpiresAtUnix int64       `json:"expires_at_unix"`
	Nonce         string      `json:"nonce"`
}

// SignedHostAttestation is the body plus the issuer's signature over
// HostAttestationSigningBytes(Body) and the id of the issuer key that made it.
// Algorithm selects the signature scheme (T-710): SessionEnvelopeAlgorithm for the
// SDK envelope (Signature holds the envelope JSON), or empty / AlgorithmEd25519 for
// a legacy ed25519 attestation (Signature holds the 64 raw bytes, verify only).
type SignedHostAttestation struct {
	Body      HostAttestationBody `json:"body"`
	KeyID     string              `json:"key_id"`
	Algorithm string              `json:"algorithm,omitempty"`
	Signature []byte              `json:"signature"`
}

// HostAttestationSigningBytes is the exact byte string the issuer signs: the schema
// tag, a zero byte, then the canonical JSON of the body.
func HostAttestationSigningBytes(b HostAttestationBody) ([]byte, error) {
	raw, err := json.Marshal(b)
	if err != nil {
		return nil, err
	}
	return append([]byte(HostAttestationSchema+"\x00"), raw...), nil
}

// VerifyHostAttestation returns HostingKnirvHosted ONLY when every check passes, else
// HostingEverythingElse (fail closed; there is no error path that raises a tier):
//   - trusted is configured (non-nil) and KeyID names a key it knows, with ok=true and a
//     well-formed 32-byte Ed25519 key (no issuer key configured means everything_else);
//   - the signature verifies over HostAttestationSigningBytes(Body);
//   - the body schema is HostAttestationSchema, host id, nonce and stem id are non-empty,
//     and the tier is exactly "knirv_hosted";
//   - the attested stem equals stemID (the Stem the caller is deciding about);
//   - the window is valid: expiry after issue, now before expiry, issue not more than a
//     minute ahead of now.
//
// It does no I/O and reads no clock: now is the caller's. A Stem's own claim is not an
// input: the function takes no tier string from the Stem or its bundle.
func VerifyHostAttestation(att SignedHostAttestation, stemID string, trusted IssuerResolver, now time.Time) HostingTier {
	// Legacy ed25519 attestations only (Q2 a, verify only). An envelope attestation is
	// refused here and goes through VerifyHostAttestationSession.
	if att.Algorithm != "" && att.Algorithm != AlgorithmEd25519 {
		return HostingEverythingElse
	}
	if trusted == nil || att.KeyID == "" || stemID == "" {
		return HostingEverythingElse
	}
	pub, ok := trusted(att.KeyID)
	if !ok || len(pub) != ed25519.PublicKeySize {
		return HostingEverythingElse
	}
	msg, err := HostAttestationSigningBytes(att.Body)
	if err != nil || len(att.Signature) != ed25519.SignatureSize {
		return HostingEverythingElse
	}
	// The signature check runs in the SDK core (evidence.ed25519_verify), not in Go.
	if valid, verr := verifyEd25519(pub, msg, base64.StdEncoding.EncodeToString(att.Signature)); verr != nil || !valid {
		return HostingEverythingElse
	}
	return hostAttestationBodyTier(att.Body, stemID, now)
}

// VerifyHostAttestationSession is VerifyHostAttestation for an SDK-envelope attestation
// (T-710, Q3/Q4 a). It returns HostingKnirvHosted ONLY when the attestation names
// SessionEnvelopeAlgorithm, KeyID resolves in sessions to a registered session key,
// the envelope verifies over HostAttestationSigningBytes(Body) for that address and
// chain, and the body passes the same checks as VerifyHostAttestation. Fail closed.
func VerifyHostAttestationSession(att SignedHostAttestation, stemID string, sessions SessionResolver, now time.Time) HostingTier {
	if sessions == nil || att.KeyID == "" || stemID == "" || att.Algorithm != SessionEnvelopeAlgorithm {
		return HostingEverythingElse
	}
	key, ok := sessions(att.KeyID)
	if !ok || len(att.Signature) == 0 {
		return HostingEverythingElse
	}
	msg, err := HostAttestationSigningBytes(att.Body)
	if err != nil {
		return HostingEverythingElse
	}
	value := base64.StdEncoding.EncodeToString(att.Signature)
	if err := VerifyPayloadEnvelope(value, key.Address, key.ChainID, knirvsigning.PurposeDveEvidenceBundle, msg); err != nil {
		return HostingEverythingElse
	}
	return hostAttestationBodyTier(att.Body, stemID, now)
}

// SignHostAttestation issues an envelope attestation (T-710) for body through the
// issuer's SDK session signer (a knirvsigning.RemoteSigner, D6a). The signature is the
// SDK envelope over HostAttestationSigningBytes(body), valid from now.
func SignHostAttestation(ctx context.Context, signer knirvsigning.RemoteSigner, keyID, chainID string, body HostAttestationBody, now time.Time) (SignedHostAttestation, error) {
	if keyID == "" {
		return SignedHostAttestation{}, &VerifyError{Code: "signer", Message: "issuer key id is required"}
	}
	msg, err := HostAttestationSigningBytes(body)
	if err != nil {
		return SignedHostAttestation{}, err
	}
	value, err := SignPayloadEnvelope(ctx, signer, knirvsigning.PurposeDveEvidenceBundle, chainID, msg, now)
	if err != nil {
		return SignedHostAttestation{}, err
	}
	wire, err := base64.StdEncoding.DecodeString(value)
	if err != nil {
		return SignedHostAttestation{}, err
	}
	return SignedHostAttestation{Body: body, KeyID: keyID, Algorithm: SessionEnvelopeAlgorithm, Signature: wire}, nil
}

// hostAttestationBodyTier holds the body checks shared by both verifiers: schema,
// required fields, tier exactly knirv_hosted, stem match and the validity window.
func hostAttestationBodyTier(b HostAttestationBody, stemID string, now time.Time) HostingTier {
	if b.Schema != HostAttestationSchema || b.HostID == "" || b.Nonce == "" || b.StemID == "" || b.StemID != stemID || b.Tier != HostingKnirvHosted {
		return HostingEverythingElse
	}
	if b.ExpiresAtUnix <= b.IssuedAtUnix || now.Unix() >= b.ExpiresAtUnix || time.Unix(b.IssuedAtUnix, 0).After(now.Add(hostAttestationSkew)) {
		return HostingEverythingElse
	}
	return HostingKnirvHosted
}

// ScopeFor returns ScopeKnirvBacked ONLY when the tier is HostingKnirvHosted AND
// signerKeyID resolves to a well-formed Ed25519 public key in trusted: the KNIRV
// trusted-ISSUER set, separate from the bundle-verification resolver (see
// IssuerResolver). Passing the general verification resolver here would make the label
// rest on the tier input alone. Every other case, including a nil resolver, an empty
// key id, a key the resolver does not know, or a resolver that reports a malformed key
// or ok=false, is ScopeSelfAttested (fail closed).
//
// The tier must be the result of VerifyHostAttestation (or a KNIRV-run registry at bind
// time); a bundle's or Stem's own tier claim must never be passed here.
func ScopeFor(tier HostingTier, signerKeyID string, trusted IssuerResolver) ProofScope {
	if ParseHostingTier(string(tier)) != HostingKnirvHosted {
		return ScopeSelfAttested
	}
	if signerKeyID == "" || trusted == nil {
		return ScopeSelfAttested
	}
	pub, ok := trusted(signerKeyID)
	if !ok || len(pub) != ed25519.PublicKeySize {
		return ScopeSelfAttested
	}
	return ScopeKnirvBacked
}

// ScopeForSession is ScopeFor for the SDK-envelope issuer set (T-710). It returns
// ScopeKnirvBacked only when the tier is HostingKnirvHosted AND signerKeyID resolves
// in sessions to a registered session key with a non-empty address and chain. Every
// other case is ScopeSelfAttested (fail closed). The tier must still be the result of
// VerifyHostAttestationSession.
func ScopeForSession(tier HostingTier, signerKeyID string, sessions SessionResolver) ProofScope {
	if ParseHostingTier(string(tier)) != HostingKnirvHosted {
		return ScopeSelfAttested
	}
	if signerKeyID == "" || sessions == nil {
		return ScopeSelfAttested
	}
	key, ok := sessions(signerKeyID)
	if !ok || key.Address == "" || key.ChainID == "" {
		return ScopeSelfAttested
	}
	return ScopeKnirvBacked
}
