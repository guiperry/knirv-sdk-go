// Proof export: the SDK half of pivot Story 8 (T-247, unit S1).
//
// A proof export is a signed manifest over a time range of one Stem's completed
// DVE session records, optionally carrying the Cortex release feed and a host
// attestation. The manifest is the only new signature: every inner object keeps
// its own signature, and the manifest binds them by an entry Merkle root and by
// the feed and attestation digests.
//
// The file never carries a hosting tier, a proof scope, a trust label or a
// public key. The verifier derives those from its own registry or from a
// verified host attestation (T-247 design §2.7, §4); a file that could name its
// own label would not be a proof.
//
// HOLD (S5-1a / T-230): the HostAttestation field is typed
// *SignedHostAttestation, which arrives with dveevidence/hosting_scope.go
// (S5-1a v3, applied with the T-230 batch). Until T-230 lands this file does not
// compile; nothing else here depends on the labels unit.
package dveevidence

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"time"

	knirvsigning "github.com/guiperry/knirv-sdk-go/signing"
)

// ProofExportSchema is the envelope schema of a proof export.
const ProofExportSchema = "knirv.proof-export.v1"

// entryDigestDomain separates the entry digest from every other SHA-256 use in
// this package. The zero byte after it keeps the tag unambiguous.
const entryDigestDomain = "knirv.proof-export.entry.v1"

// SessionRecord is one completed session as stored by the DVE trail: the signed
// bundle plus the evidence (event log and artifact hashes) it commits to. It is
// the builder's input type, not a wire type.
type SessionRecord struct {
	Bundle   Bundle
	Evidence *Evidence
}

// ProofEntry is one exported record with its content digest.
type ProofEntry struct {
	Record   Bundle   `json:"record"`
	Evidence Evidence `json:"evidence"`
	Digest   string   `json:"digest"`
}

// ProofExport is the portable, signed proof bundle for a time range. Field
// order is the wire order. Feed, HostAttestation and their digests are present
// only when the section is embedded; the manifest signature covers all of them
// through ProofExportClaim.
type ProofExport struct {
	Schema            string                 `json:"schema"`
	ExportID          string                 `json:"export_id"`
	StemID            string                 `json:"stem_id"`
	CortexID          string                 `json:"cortex_id,omitempty"`
	KeyID             string                 `json:"key_id"`
	From              string                 `json:"from"`
	To                string                 `json:"to"`
	CreatedAt         string                 `json:"created_at"`
	EntryCount        int                    `json:"entry_count"`
	EntryRoot         string                 `json:"entry_root"`
	Entries           []ProofEntry           `json:"entries"`
	Feed              *FeedExport            `json:"feed,omitempty"`
	FeedDigest        string                 `json:"feed_digest,omitempty"`
	HostAttestation   *SignedHostAttestation `json:"host_attestation,omitempty"`
	AttestationDigest string                 `json:"attestation_digest,omitempty"`
	Signature         *Signature             `json:"signature,omitempty"`
}

// ProofExportClaim is what the manifest signature covers. Every header field is
// in it; entries are bound by EntryRoot and the optional sections by their
// digests. No field may be added to the envelope without adding it here.
type ProofExportClaim struct {
	Schema            string `json:"schema"`
	ExportID          string `json:"export_id"`
	StemID            string `json:"stem_id"`
	CortexID          string `json:"cortex_id"`
	KeyID             string `json:"key_id"`
	From              string `json:"from"`
	To                string `json:"to"`
	CreatedAt         string `json:"created_at"`
	EntryCount        int    `json:"entry_count"`
	EntryRoot         string `json:"entry_root"`
	FeedDigest        string `json:"feed_digest"`
	AttestationDigest string `json:"attestation_digest"`
}

// FeedExport mirrors the JSON wire shape of KNIRVSERVER's releasefeed.Export.
// The SDK cannot import the server's internal package, so the shape is copied
// here field for field and in the same order; S4 converts releasefeed.Export to
// this type before verification. A field added to releasefeed.Export later must
// be added here too, or FeedDigest silently stops covering it.
type FeedExport struct {
	SchemaVersion  uint32      `json:"schema_version"`
	CortexID       string      `json:"cortex_id"`
	Count          int         `json:"count"`
	FirstCortexSeq uint64      `json:"first_cortex_seq"`
	LastCortexSeq  uint64      `json:"last_cortex_seq"`
	Entries        []FeedEntry `json:"entries"`
}

// FeedEntry mirrors releasefeed.Entry's JSON wire shape (see FeedExport).
type FeedEntry struct {
	SchemaVersion  uint32                     `json:"schema_version"`
	Seq            uint64                     `json:"seq"`
	PrevHash       string                     `json:"prev_hash"`
	CortexSeq      uint64                     `json:"cortex_seq"`
	CortexPrevHash string                     `json:"cortex_prev_hash"`
	CortexID       string                     `json:"cortex_id"`
	GrantID        string                     `json:"grant_id"`
	StemID         string                     `json:"stem_id"`
	ConnectionID   string                     `json:"connection_id"`
	Kind           string                     `json:"kind"`
	ResourceID     string                     `json:"resource_id"`
	RefID          string                     `json:"ref_id"`
	AmountNRN      string                     `json:"amount_nrn"`
	TimeUnix       int64                      `json:"time_unix"`
	Signed         knirvsigning.SignedMessage `json:"signed"`
}

// ExportRequest is one ExportRange call. Only Signer, StemID, Records, From,
// To and ExportID are required; CreatedAt defaults to the wall clock read once,
// and Feed, CortexID and HostAttestation embed the optional sections.
type ExportRequest struct {
	Signer          *Signer
	StemID          string
	Records         []SessionRecord
	From            time.Time
	To              time.Time
	ExportID        string
	CreatedAt       time.Time
	Feed            *FeedExport
	CortexID        string
	HostAttestation *SignedHostAttestation
}

// EntryDigest is the v1 entry digest: SHA-256 over a domain tag, then the record
// and evidence JSON, each length-prefixed with a big-endian uint64 so the two
// blobs can never be confused. The JSON is Go's json.Marshal of the structs, the
// same deterministic encoding the record signature uses.
func EntryDigest(record Bundle, evidence Evidence) (string, error) {
	recordJSON, err := json.Marshal(record)
	if err != nil {
		return "", fmt.Errorf("proof export: encode record: %w", err)
	}
	evidenceJSON, err := json.Marshal(evidence)
	if err != nil {
		return "", fmt.Errorf("proof export: encode evidence: %w", err)
	}
	var preimage bytes.Buffer
	preimage.WriteString(entryDigestDomain)
	preimage.WriteByte(0)
	var length [8]byte
	binary.BigEndian.PutUint64(length[:], uint64(len(recordJSON)))
	preimage.Write(length[:])
	preimage.Write(recordJSON)
	binary.BigEndian.PutUint64(length[:], uint64(len(evidenceJSON)))
	preimage.Write(length[:])
	preimage.Write(evidenceJSON)
	return sha256Hex(preimage.Bytes()), nil
}

// FeedDigest is SHA-256 over Go's json.Marshal of the embedded feed, so the
// digest is over the decoded struct, not over whatever whitespace the producer
// wrote (XREAD T-247 F1). Two encodings of the same feed give the same digest,
// and the manifest signature binds the feed by it.
func FeedDigest(feed *FeedExport) (string, error) {
	if feed == nil {
		return "", nil
	}
	raw, err := json.Marshal(feed)
	if err != nil {
		return "", fmt.Errorf("proof export: encode feed: %w", err)
	}
	return sha256Hex(raw), nil
}

// AttestationDigest is SHA-256 over Go's json.Marshal of the host attestation.
// The attestation is a hint the verifier re-verifies; the digest only binds the
// bytes to the manifest.
func AttestationDigest(att *SignedHostAttestation) (string, error) {
	if att == nil {
		return "", nil
	}
	raw, err := json.Marshal(att)
	if err != nil {
		return "", fmt.Errorf("proof export: encode host attestation: %w", err)
	}
	return sha256Hex(raw), nil
}

// CanonicalPolicyHash is SHA-256 over Go's json.Marshal of the parsed Policy:
// the canonical policy encoding the verifier compares with Bundle.PolicyHash
// (T-247 design §4.7, XREAD T-247 F2). The encoding is named here so both sides
// agree: struct field order, omitempty on the lists, "sha256:" + lowercase hex.
// How the producer computes Bundle.PolicyHash is not verified, so a mismatch is
// evidence for a warning, not proof of tampering, until that is pinned.
func CanonicalPolicyHash(policy *Policy) (string, error) {
	if policy == nil {
		return "", nil
	}
	raw, err := json.Marshal(policy)
	if err != nil {
		return "", fmt.Errorf("proof export: encode policy: %w", err)
	}
	return sha256Hex(raw), nil
}

// ClaimFor rebuilds the signed claim from the envelope body. The verifier uses
// the same function, so a field that is in the envelope but not mapped here is
// an unsigned field (mutant m10).
func ClaimFor(x *ProofExport) ProofExportClaim {
	if x == nil {
		return ProofExportClaim{}
	}
	return ProofExportClaim{
		Schema:            x.Schema,
		ExportID:          x.ExportID,
		StemID:            x.StemID,
		CortexID:          x.CortexID,
		KeyID:             x.KeyID,
		From:              x.From,
		To:                x.To,
		CreatedAt:         x.CreatedAt,
		EntryCount:        x.EntryCount,
		EntryRoot:         x.EntryRoot,
		FeedDigest:        x.FeedDigest,
		AttestationDigest: x.AttestationDigest,
	}
}

// ProofExportSigningBytes is the manifest signing message: the schema tag, a
// zero byte, then the canonical claim JSON.
func ProofExportSigningBytes(claim ProofExportClaim) ([]byte, error) {
	raw, err := json.Marshal(claim)
	if err != nil {
		return nil, fmt.Errorf("proof export: encode claim: %w", err)
	}
	return append([]byte(ProofExportSchema+"\x00"), raw...), nil
}

// SignProofExportClaim signs the manifest claim with the Stem's DVE key: the
// same ed25519 key, Signature type and core verification path as the session
// bundles, over the dedicated claim bytes (never a borrowed Bundle claim).
func (s *Signer) SignProofExportClaim(claim ProofExportClaim) (*Signature, error) {
	if s == nil {
		return nil, &VerifyError{Code: "signer", Message: "signer not configured"}
	}
	msg, err := ProofExportSigningBytes(claim)
	if err != nil {
		return nil, err
	}
	// The signing runs in the SDK core (evidence.ed25519_sign, RFC 8032 from the
	// 32-byte seed). Ed25519 is deterministic, so the bytes match the former
	// stdlib ed25519.Sign output for the same key and message.
	var signed struct {
		Signature string `json:"signature_base64"`
	}
	if err := evidence("evidence.ed25519_sign", map[string]any{
		"seed_base64":    base64.StdEncoding.EncodeToString(s.priv.Seed()),
		"message_base64": base64.StdEncoding.EncodeToString(msg),
	}, &signed); err != nil {
		return nil, &VerifyError{Code: "signer", Message: "sdk core ed25519 sign failed: " + err.Error()}
	}
	if signed.Signature == "" {
		return nil, &VerifyError{Code: "signer", Message: "sdk core returned an empty signature"}
	}
	return &Signature{
		KeyID:     s.KeyID,
		Algorithm: AlgorithmEd25519,
		Value:     signed.Signature,
	}, nil
}

// ExportRange selects the records whose CompletedAt falls in the half-open
// range [From, To), refuses anything the verifier would reject, and signs the
// manifest. It never silently skips a malformed or dishonest record: a record
// that parses but is out of range is skipped, everything else is a refusal.
//
// Refusals (each is a hard line from the T-247 design): empty or inverted
// range; empty or malformed export_id; unsigned record or record signed by
// another key; record bound to another Stem; record without event-log evidence;
// record with artifacts but no artifact evidence (v2 R2); record rejected by
// the full VerifyBundle (corrupt signature bytes, broken hash chain, bad
// Merkle root - MaxEvidenceAge stays 0, v2 R1); duplicate session or duplicate
// digest; empty selection; empty Merkle root from an unavailable SDK core.
func ExportRange(req ExportRequest) (*ProofExport, error) {
	if req.Signer == nil {
		return nil, &VerifyError{Code: "export", Message: "signer not configured"}
	}
	if req.StemID == "" {
		return nil, &VerifyError{Code: "export", Message: "stem id is required"}
	}
	if req.Signer.KeyID == "" {
		return nil, &VerifyError{Code: "export", Message: "signer key id is required"}
	}
	if err := validExportID(req.ExportID); err != nil {
		return nil, err
	}
	if !req.To.After(req.From) {
		return nil, &VerifyError{Code: "export", Message: "empty or inverted time range"}
	}
	if req.Feed != nil && req.CortexID == "" {
		return nil, &VerifyError{Code: "export", Message: "cortex id is required when a feed is embedded"}
	}
	if req.Feed != nil && req.Feed.CortexID != req.CortexID {
		return nil, &VerifyError{Code: "export", Message: "feed cortex " + req.Feed.CortexID + " does not match cortex id " + req.CortexID}
	}
	createdAt := req.CreatedAt
	if createdAt.IsZero() {
		createdAt = time.Now()
	}
	x := &ProofExport{
		Schema:    ProofExportSchema,
		ExportID:  req.ExportID,
		StemID:    req.StemID,
		CortexID:  req.CortexID,
		KeyID:     req.Signer.KeyID,
		From:      req.From.UTC().Format(time.RFC3339),
		To:        req.To.UTC().Format(time.RFC3339),
		CreatedAt: createdAt.UTC().Format(time.RFC3339),
	}
	// The export is refused for anything the verifier would reject, so the
	// Stem key's public half is the only resolver needed here.
	resolver := ResolverFromPublicKeys(map[string]ed25519.PublicKey{req.Signer.KeyID: req.Signer.Public()})
	seenSession := make(map[string]bool)
	seenDigest := make(map[string]bool)
	for i, rec := range req.Records {
		done, err := time.Parse(time.RFC3339, rec.Bundle.CompletedAt)
		if err != nil {
			return nil, &VerifyError{Code: "export", Message: fmt.Sprintf("record %d has an invalid completed_at", i)}
		}
		if done.Before(req.From) || !done.Before(req.To) {
			continue
		}
		if rec.Bundle.Signature == nil {
			return nil, &VerifyError{Code: "export", Message: fmt.Sprintf("record %d is unsigned", i)}
		}
		if rec.Bundle.Signature.KeyID != req.Signer.KeyID {
			return nil, &VerifyError{Code: "export", Message: fmt.Sprintf("record %d is signed by %q, not the Stem key %q", i, rec.Bundle.Signature.KeyID, req.Signer.KeyID)}
		}
		if rec.Bundle.DVEID != req.StemID {
			return nil, &VerifyError{Code: "export", Message: fmt.Sprintf("record %d DVEID %q is not bound to the Stem %q", i, rec.Bundle.DVEID, req.StemID)}
		}
		if rec.Evidence == nil || len(rec.Evidence.Events) == 0 {
			return nil, &VerifyError{Code: "export", Message: fmt.Sprintf("record %d has no event-log evidence", i)}
		}
		hasArtifacts := rec.Bundle.ArtifactMerkleRoot != "" || len(rec.Bundle.Artifacts) > 0
		if hasArtifacts && len(rec.Evidence.ArtifactHashes) == 0 {
			return nil, &VerifyError{Code: "export", Message: fmt.Sprintf("record %d has artifacts but no artifact evidence", i)}
		}
		report, err := VerifyBundle(&rec.Bundle, VerifyOptions{Resolver: resolver, Evidence: rec.Evidence})
		if err != nil {
			return nil, &VerifyError{Code: "export", Message: fmt.Sprintf("record %d failed verification: %v", i, err)}
		}
		// Only a fully verified record may be exported: rejected, recorded,
		// accepted or quarantined are all entry failures.
		switch report.Status {
		case StatusVerified, StatusVerifiedWithWarnings:
		default:
			return nil, &VerifyError{Code: "export", Message: fmt.Sprintf("record %d is %s: %s", i, report.Status, report.Summary)}
		}
		for _, c := range report.Checks {
			if !c.Skipped {
				continue
			}
			// A skipped check is never a pass: the hash chain is always
			// required, and the Merkle root is required when the bundle
			// carries artifacts (v2 R2, hard line H15).
			if c.Name == "hash_chain" {
				return nil, &VerifyError{Code: "export", Message: fmt.Sprintf("record %d hash chain was not checked", i)}
			}
			if c.Name == "merkle_root" && hasArtifacts {
				return nil, &VerifyError{Code: "export", Message: fmt.Sprintf("record %d artifact Merkle root was not checked", i)}
			}
		}
		if seenSession[rec.Bundle.SessionID] {
			return nil, &VerifyError{Code: "export", Message: fmt.Sprintf("duplicate session %q in range", rec.Bundle.SessionID)}
		}
		seenSession[rec.Bundle.SessionID] = true
		digest, err := EntryDigest(rec.Bundle, *rec.Evidence)
		if err != nil {
			return nil, err
		}
		if seenDigest[digest] {
			return nil, &VerifyError{Code: "export", Message: fmt.Sprintf("duplicate entry digest for session %q", rec.Bundle.SessionID)}
		}
		seenDigest[digest] = true
		x.Entries = append(x.Entries, ProofEntry{Record: rec.Bundle, Evidence: *rec.Evidence, Digest: digest})
	}
	if len(x.Entries) == 0 {
		return nil, &VerifyError{Code: "export", Message: "no completed records in range"}
	}
	digests := make([]string, len(x.Entries))
	for i, e := range x.Entries {
		digests[i] = e.Digest
	}
	x.EntryRoot = MerkleRoot(digests)
	if x.EntryRoot == "" {
		return nil, &VerifyError{Code: "export", Message: "entry Merkle root unavailable (SDK core)"}
	}
	x.EntryCount = len(x.Entries)
	if req.Feed != nil {
		digest, err := FeedDigest(req.Feed)
		if err != nil {
			return nil, err
		}
		feed := *req.Feed
		x.Feed = &feed
		x.FeedDigest = digest
	}
	if req.HostAttestation != nil {
		digest, err := AttestationDigest(req.HostAttestation)
		if err != nil {
			return nil, err
		}
		att := *req.HostAttestation
		x.HostAttestation = &att
		x.AttestationDigest = digest
	}
	claim := ClaimFor(x)
	sig, err := req.Signer.SignProofExportClaim(claim)
	if err != nil {
		return nil, err
	}
	x.Signature = sig
	return x, nil
}

// validExportID checks the export id: 1..256 printable ASCII bytes, no space.
// The id doubles as the manifest signing nonce, so it must be unambiguous.
func validExportID(id string) error {
	if id == "" {
		return &VerifyError{Code: "export", Message: "export id is required"}
	}
	if len(id) > 256 {
		return &VerifyError{Code: "export", Message: "export id is longer than 256 bytes"}
	}
	for i := 0; i < len(id); i++ {
		if id[i] < 0x21 || id[i] > 0x7e {
			return &VerifyError{Code: "export", Message: "export id must be printable ASCII without spaces"}
		}
	}
	return nil
}
