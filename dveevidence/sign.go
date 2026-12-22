package dveevidence

import (
	"encoding/base64"
	"encoding/json"

	"crypto/ed25519"
)

// Bundle signing moved to the SDK envelope (T-710, Q1-Q4 ruling 2026-12-22): see
// SignEnvelope and VerifySessionSignature in session_envelope.go. The ed25519 Signer
// is removed; nothing in this package creates a new ed25519 signature. The ed25519
// verify path below is kept verify-only for existing bundles and manifests (Q2 a).

type SigningClaim struct {
	SchemaVersion      string `json:"schema_version"`
	SessionID          string `json:"session_id"`
	DVEID              string `json:"dve_id"`
	UserID             string `json:"user_id"`
	ProjectID          string `json:"project_id"`
	PolicyHash         string `json:"policy_hash"`
	EventLogRoot       string `json:"eventlog_root"`
	ArtifactMerkleRoot string `json:"artifact_merkle_root"`
	WorkspaceBaseHash  string `json:"workspace_base_hash"`
	WorkspaceFinalHash string `json:"workspace_final_hash"`
	EventBundleRoot    string `json:"event_bundle_root,omitempty"`
}

func ClaimFromBundle(b *Bundle) SigningClaim {
	return SigningClaim{
		SchemaVersion:      b.SchemaVersion,
		SessionID:          b.SessionID,
		DVEID:              b.DVEID,
		UserID:             b.UserID,
		ProjectID:          b.ProjectID,
		PolicyHash:         b.PolicyHash,
		EventLogRoot:       b.EventLogRoot,
		ArtifactMerkleRoot: b.ArtifactMerkleRoot,
		WorkspaceBaseHash:  b.WorkspaceBaseHash,
		WorkspaceFinalHash: b.WorkspaceFinalHash,
		EventBundleRoot:    b.EventBundleRoot,
	}
}

func SigningMessage(b *Bundle) ([]byte, error) {
	return json.Marshal(ClaimFromBundle(b))
}

type KeyResolver func(keyID string) (ed25519.PublicKey, bool)

// ResolverFromPublicKeys adapts a static public-key map to the legacy verifier.
// Deprecated: legacy ed25519 verify only (Q2 a). New signatures use SessionResolver.
func ResolverFromPublicKeys(keys map[string]ed25519.PublicKey) KeyResolver {
	return func(keyID string) (ed25519.PublicKey, bool) { pub, ok := keys[keyID]; return pub, ok }
}

// VerifySignature checks a legacy ed25519 bundle signature. Verify only.
// Deprecated: kept for existing bundles (Q2 a); new bundles use VerifySessionSignature.
func VerifySignature(b *Bundle, resolver KeyResolver) (bool, error) {
	if b == nil || b.Signature == nil {
		return false, nil
	}
	if b.Signature.Algorithm != AlgorithmEd25519 {
		return false, &VerifyError{Code: "signature", Message: "unsupported algorithm " + b.Signature.Algorithm}
	}
	if resolver == nil {
		return false, nil
	}
	pub, ok := resolver(b.Signature.KeyID)
	if !ok {
		return false, &VerifyError{Code: "signature", Message: "unknown signing key " + b.Signature.KeyID}
	}
	msg, err := SigningMessage(b)
	if err != nil {
		return false, err
	}
	return verifyEd25519(pub, msg, b.Signature.Value)
}

// verifyEd25519 checks an Ed25519 signature in the SDK core (evidence.ed25519_verify),
// which owns the key and signature checks. A refusal carries the core's code and
// message; the code is kept in the message so each failure class stays visible.
// Verify only: nothing in this package signs with ed25519 any more.
func verifyEd25519(pub ed25519.PublicKey, msg []byte, signatureB64 string) (bool, error) {
	var verdict struct {
		Valid   bool   `json:"valid"`
		Code    string `json:"code"`
		Message string `json:"message"`
	}
	if err := evidence("evidence.ed25519_verify", map[string]any{
		"public_key_base64": base64.StdEncoding.EncodeToString(pub),
		"message_base64":    base64.StdEncoding.EncodeToString(msg),
		"signature_base64":  signatureB64,
	}, &verdict); err != nil {
		return false, err
	}
	if verdict.Valid {
		return true, nil
	}
	message := verdict.Message
	if message == "" {
		message = "signature verification failed"
	}
	return false, &VerifyError{Code: "signature", Message: message}
}
