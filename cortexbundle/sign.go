package cortexbundle

import (
	"crypto/rand"
	"encoding/hex"
	"sort"
	"time"

	knirvsigning "github.com/guiperry/knirv-sdk-go/signing"
)

// NewBundle starts an empty bundle for chainID created at createdAt. The id is
// random and the expiry is createdAt plus the maximum validity.
func NewBundle(chainID string, createdAt time.Time) (*Bundle, error) {
	if chainID == "" {
		return nil, errf(CodeManifest, "chain_id is required")
	}
	id, err := NewBundleID()
	if err != nil {
		return nil, err
	}
	b := &Bundle{}
	b.Schema = SchemaVersion
	b.Manifest.ChainID = chainID
	b.Manifest.BundleID = id
	b.Manifest.CreatedAtUnix = createdAt.Unix()
	b.Manifest.ExpiresAtUnix = createdAt.Add(BundleValidity).Unix()
	return b, nil
}

// NewBundleID returns a fresh "bndl-" id from 16 random bytes.
func NewBundleID() (string, error) {
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", errf(CodeManifest, "bundle id randomness: %v", err)
	}
	return BundleIDPrefix + hex.EncodeToString(raw[:]), nil
}

// AddRecord appends one record, keeping the manifest and the carried records
// sorted by record id. The body is validated and the content hash and length
// are computed from content. Duplicate record ids are refused.
func (b *Bundle) AddRecord(body RecordBody, content []byte) error {
	if b == nil {
		return errf(CodeManifest, "nil bundle")
	}
	if err := validateRecordBody(body); err != nil {
		return err
	}
	for _, e := range b.Manifest.Records {
		if e.Body.RecordID == body.RecordID {
			return errf(CodeRecords, "duplicate record id %q", body.RecordID)
		}
	}
	contentHash, err := hashHex(content)
	if err != nil {
		return err
	}
	b.Manifest.Records = append(b.Manifest.Records, Entry{
		Body:        body,
		ContentHash: contentHash,
		ContentLen:  len(content),
	})
	b.Records = append(b.Records, Record{RecordID: body.RecordID, Content: base64Std(content)})
	sortRecords(b)
	return nil
}

// Sign fills the manifest sender fields from privateKey when they are empty,
// refuses them when they disagree with it, validates the bundle and signs the
// canonical manifest bytes.
func Sign(privateKey []byte, b *Bundle) error {
	if b == nil {
		return errf(CodeManifest, "nil bundle")
	}
	if b.Schema != SchemaVersion {
		return errf(CodeSchema, "schema %q is not %q", b.Schema, SchemaVersion)
	}
	signer, err := knirvsigning.NewLocalSigner(privateKey)
	if err != nil {
		return errf(CodeSender, "derive sender identity: %v", err)
	}
	pub := signer.PublicKey()
	address := signer.Address()
	cortexID, err := CortexID(pub)
	if err != nil {
		return err
	}
	m := &b.Manifest
	if m.SenderPublicKey == "" {
		m.SenderPublicKey = hex.EncodeToString(pub)
	} else if m.SenderPublicKey != hex.EncodeToString(pub) {
		return errf(CodeSender, "manifest sender_public_key does not match the signing key")
	}
	if m.SenderAddress == "" {
		m.SenderAddress = address
	} else if m.SenderAddress != address {
		return errf(CodeSender, "manifest sender_address does not match the signing key")
	}
	if m.SenderCortexID == "" {
		m.SenderCortexID = cortexID
	} else if m.SenderCortexID != cortexID {
		return errf(CodeSender, "manifest sender_cortex_id does not match the signing key")
	}
	if err := validateBundle(b); err != nil {
		return err
	}
	payload, err := EncodeManifest(*m)
	if err != nil {
		return err
	}
	signed, err := knirvsigning.SignMessage(privateKey, knirvsigning.MessageEnvelope{
		SchemaVersion: knirvsigning.MessageSchemaVersion,
		Domain:        knirvsigning.CortexDomain,
		Purpose:       PurposeRecordBundle,
		ChainID:       m.ChainID,
		Nonce:         m.BundleID,
		IssuedAtUnix:  m.CreatedAtUnix,
		ExpiresAtUnix: m.ExpiresAtUnix,
		Payload:       payload,
	})
	if err != nil {
		return errf(CodeSignature, "sign manifest: %v", err)
	}
	b.Signature = Signature{
		Envelope:  base64Std(signed.Envelope),
		Signature: base64Std(signed.Signature),
		PublicKey: base64Std(signed.PublicKey),
		Address:   signed.Address,
	}
	return nil
}

func sortRecords(b *Bundle) {
	sort.Slice(b.Manifest.Records, func(i, j int) bool {
		return b.Manifest.Records[i].Body.RecordID < b.Manifest.Records[j].Body.RecordID
	})
	sort.Slice(b.Records, func(i, j int) bool {
		return b.Records[i].RecordID < b.Records[j].RecordID
	})
}
