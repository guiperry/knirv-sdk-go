// Package cortexbundle implements the signed, portable Cortex record bundle
// format (Story 7, T-246 unit B1): the wire types, canonical encoding, the
// manifest digest, Sign and Verify with size limits, the sender self-check and
// sender pinning. It is a library only: no CLI and no server code lives here.
//
// A bundle is a signed JSON file of selected F2 records from one (Stem, Cortex)
// partition. It carries data only: no grant, capability or key. Every signature
// is a KNIRVSDK canonical message in domain knirv.cortex with purpose
// record-bundle.
package cortexbundle

import (
	"fmt"
	"time"
)

const (
	// SchemaVersion is the bundle schema this package reads and writes.
	SchemaVersion = "knirv.cortex.bundle.v1"

	// PurposeRecordBundle is the knirv.cortex purpose that signs a manifest.
	PurposeRecordBundle = "record-bundle"

	// AddressPrefix is the bech32 prefix of Cortex addresses.
	AddressPrefix = "knirv"

	// BundleIDPrefix starts every bundle id.
	BundleIDPrefix = "bndl-"

	// BundleValidity is the longest window a bundle may claim.
	BundleValidity = 365 * 24 * time.Hour

	// BundleValiditySeconds is BundleValidity in seconds.
	BundleValiditySeconds = int64(BundleValidity / time.Second)

	// MaxBundleFileBytes caps the file Verify reads (128 MiB).
	MaxBundleFileBytes = 128 << 20

	// MaxRecordsPerBundle caps the entries in one bundle.
	MaxRecordsPerBundle = 1000

	// MaxContentBytesPerRecord caps one record's plaintext content (4 MiB).
	MaxContentBytesPerRecord = 4 << 20

	// MaxTotalContentBytes caps the plaintext content of a whole bundle (64 MiB).
	MaxTotalContentBytes = 64 << 20

	// MaxIDLen caps record_id, type and schema_version.
	MaxIDLen = 256

	// MaxRecordIDLen caps a record_id at the T-287 store rule (idOK, 1..128).
	MaxRecordIDLen = 128

	// compressedPubKeyLen is the length of a compressed secp256k1 public key.
	compressedPubKeyLen = 33

	// contentHashHexLen is the length of a lowercase hex sha256 digest.
	contentHashHexLen = 64
)

// Error codes reported by this package.
const (
	CodeRead       = "read"
	CodeParse      = "parse"
	CodeSchema     = "schema"
	CodeCanonical  = "canonical"
	CodeManifest   = "manifest"
	CodeRecords    = "records"
	CodeSender     = "sender"
	CodeSignature  = "signature"
	CodeEnvelope   = "envelope"
	CodeContent    = "content"
	CodePin        = "pin"
	CodeBase64     = "base64"
	CodeHex        = "hex"
	CodeLimit      = "limits"
	CodeChain      = "chain"
	CodeRecordBody = "record_body"
	CodeCore       = "core"
)

// Error is a signing or verification failure with a stable code.
type Error struct {
	Code    string
	Message string
}

func (e *Error) Error() string {
	return "cortexbundle: " + e.Code + ": " + e.Message
}

func errf(code, format string, args ...any) error {
	return &Error{Code: code, Message: fmt.Sprintf(format, args...)}
}

// Bundle is one signed bundle file.
type Bundle struct {
	Schema    string    `json:"schema"`
	Manifest  Manifest  `json:"manifest"`
	Records   []Record  `json:"records"`
	Signature Signature `json:"signature"`
}

// Manifest is the signed part of a bundle. It names the sender's partition for
// display only; a recipient never stores these ids.
type Manifest struct {
	SenderCortexID  string  `json:"sender_cortex_id"`
	SenderStemID    string  `json:"sender_stem_id,omitempty"`
	SenderPublicKey string  `json:"sender_public_key"`
	SenderAddress   string  `json:"sender_address"`
	ChainID         string  `json:"chain_id"`
	BundleID        string  `json:"bundle_id"`
	CreatedAtUnix   int64   `json:"created_at_unix"`
	ExpiresAtUnix   int64   `json:"expires_at_unix"`
	Records         []Entry `json:"records"`
}

// Entry is the manifest half of one record: the original F2 body plus the hash
// and length of the plaintext content carried beside it.
type Entry struct {
	Body        RecordBody `json:"body"`
	ContentHash string     `json:"content_hash"`
	ContentLen  int        `json:"content_len"`
}

// Record is the carried half of one record.
type Record struct {
	RecordID string `json:"record_id"`
	Content  string `json:"content"`
}

// Signature is the SDK canonical signature over the canonical manifest bytes.
type Signature struct {
	Envelope  string `json:"envelope"`
	Signature string `json:"signature"`
	PublicKey string `json:"public_key"`
	Address   string `json:"address"`
}

// CortexID derives a Cortex id from a compressed public key exactly as the CLI
// does: "cortex-" + hex(sha256(pub)[:16]). The hash runs in the SDK core.
func CortexID(compressedPubKey []byte) (string, error) {
	sum, err := hashHex(compressedPubKey)
	if err != nil {
		return "", err
	}
	return "cortex-" + sum[:2*16], nil
}
