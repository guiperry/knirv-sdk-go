package signing

// Resource tickets (M3 / Q384). A resource ticket is a short-lived, single-use
// admission ticket that authorises one (resource, action) for one audience. It
// is issued by the root signer (or a promoted bootnode) and signed through the
// SDK's canonical secp256k1 message envelope. A gateway verifies it locally
// against the trusted root public keys: no Proctor round-trip is needed.
//
// The signed payload is the canonical JSON of ResourceTicket (fixed structs, no
// maps, so signer and verifier derive identical bytes), exactly as stemgrant
// does for owner grants. A verifier never trusts the ticket copy on its own: the
// recomputed canonical bytes must equal the signed envelope payload.

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"time"
)

const (
	// ResourceTicketSchema tags the stored ticket record.
	ResourceTicketSchema = "knirv.resource_ticket.v1"
	// ResourceTicketPurpose is the envelope purpose label. It is new and needs
	// owner confirmation (same status as stemgrant's "stem-grant" label).
	ResourceTicketPurpose = "resource-ticket"
	// MaxResourceTicketLifetime caps ExpiresAt-IssuedAt. "Short expiry" in
	// the M3 spec; five minutes matches the gateway's relay ticket MaxAge.
	MaxResourceTicketLifetime = 5 * time.Minute
	// ticketClockSkew is how far ahead of the verifier's clock an issue time may be.
	ticketClockSkew = 30 * time.Second
)

var (
	ErrTicketSchema       = errors.New("signing: unknown resource ticket schema")
	ErrTicketUnsigned     = errors.New("signing: resource ticket has no signature")
	ErrTicketWrongSigner  = errors.New("signing: resource ticket signer is not a trusted root key")
	ErrTicketBadSignature = errors.New("signing: resource ticket signature does not verify over this ticket")
	ErrTicketNoExpiry     = errors.New("signing: resource ticket has no expiry (fail closed)")
	ErrTicketLifetime     = errors.New("signing: resource ticket lifetime exceeds the maximum")
	ErrTicketExpired      = errors.New("signing: resource ticket expired")
	ErrTicketFuture       = errors.New("signing: resource ticket issued in the future")
	ErrTicketEpoch        = errors.New("signing: resource ticket root epoch is older than the accepted floor")
	ErrTicketNoTrustRoot  = errors.New("signing: no trusted root keys configured (fail closed)")
	ErrTicketID           = errors.New("signing: resource ticket has no unique ticket id")
)

// ResourceTicket is the signed payload. Field order is fixed by the struct.
type ResourceTicket struct {
	Schema        string `json:"schema"`
	TicketID      string `json:"ticket_id"`
	Resource      string `json:"resource"`
	Action        string `json:"action"`
	CortexID      string `json:"cortex_id,omitempty"`
	GrantID       string `json:"grant_id,omitempty"`
	ConnectionID  string `json:"connection_id,omitempty"`
	HolderPubKey  string `json:"holder_pubkey"`
	Audience      string `json:"audience"`
	MaxSpendNRN   uint64 `json:"max_spend_nrn"`
	MaxUses       uint32 `json:"max_uses"`
	RootEpoch     uint64 `json:"root_epoch"`
	IssuedAtUnix  int64  `json:"issued_at"`
	ExpiresAtUnix int64  `json:"expires_at"`
}

// ResourceTicketRecord is the transported form: the ticket plus the root's signed
// envelope. The envelope payload must equal CanonicalResourceTicket(Ticket).
type ResourceTicketRecord struct {
	Ticket ResourceTicket `json:"ticket"`
	Signed SignedMessage  `json:"signed"`
}

// NewResourceTicket fills the schema tag and the time window. The caller supplies
// the remaining fields. It does not sign anything.
func NewResourceTicket(t ResourceTicket, issuedAt, expiresAt time.Time) ResourceTicket {
	t.Schema = ResourceTicketSchema
	t.IssuedAtUnix = issuedAt.Unix()
	t.ExpiresAtUnix = expiresAt.Unix()
	return t
}

// CanonicalResourceTicket returns the bytes the root signs for t.
func CanonicalResourceTicket(t ResourceTicket) ([]byte, error) {
	return json.Marshal(t)
}

// ResourceTicketEnvelope builds the envelope a root signer must sign. Issuers that
// hold only a RemoteSigner call this and then RemoteSigner.SignMessage.
func ResourceTicketEnvelope(chainID string, t ResourceTicket) (MessageEnvelope, error) {
	if err := validateTicketShape(t); err != nil {
		return MessageEnvelope{}, err
	}
	payload, err := CanonicalResourceTicket(t)
	if err != nil {
		return MessageEnvelope{}, err
	}
	return MessageEnvelope{
		SchemaVersion: MessageSchemaVersion,
		Domain:        ChainDomain,
		Purpose:       ResourceTicketPurpose,
		ChainID:       chainID,
		Nonce:         t.TicketID,
		IssuedAtUnix:  t.IssuedAtUnix,
		ExpiresAtUnix: t.ExpiresAtUnix,
		Payload:       payload,
	}, nil
}

// SignResourceTicket is the in-process root step. Production issuers use the
// RemoteSigner path (ResourceTicketEnvelope + SignMessage) so the root key never
// enters this process.
func SignResourceTicket(rootPriv []byte, chainID string, t ResourceTicket) (ResourceTicketRecord, error) {
	env, err := ResourceTicketEnvelope(chainID, t)
	if err != nil {
		return ResourceTicketRecord{}, err
	}
	signed, err := SignMessage(rootPriv, env)
	if err != nil {
		return ResourceTicketRecord{}, fmt.Errorf("signing: sign resource ticket: %w", err)
	}
	return ResourceTicketRecord{Ticket: t, Signed: signed}, nil
}

// VerifyResourceTicket checks a record against the trusted root keys. It does not
// check single use, request scope or the connection binding (connection_id is
// signed here but compared to the live connection by the caller); the gateway's
// ResourceTicketGate does those. Checks, fail closed:
// schema, non-empty trust set, signer in trust set, canonical payload match,
// signature over the envelope, expiry present, lifetime cap, not issued in the
// future, and root epoch at or above minEpoch.
func VerifyResourceTicket(rec ResourceTicketRecord, trustedRoots [][]byte, chainID string, minEpoch uint64, now time.Time) error {
	if len(trustedRoots) == 0 {
		return ErrTicketNoTrustRoot
	}
	t := rec.Ticket
	if t.Schema != ResourceTicketSchema {
		return ErrTicketSchema
	}
	if t.TicketID == "" {
		return ErrTicketID
	}
	if len(rec.Signed.Signature) == 0 || len(rec.Signed.Envelope) == 0 {
		return ErrTicketUnsigned
	}
	if !isTrustedRoot(rec.Signed.PublicKey, trustedRoots) {
		return ErrTicketWrongSigner
	}
	if err := validateTicketShape(t); err != nil {
		return err
	}
	if t.RootEpoch < minEpoch {
		return ErrTicketEpoch
	}
	if err := CheckResourceTicketWindow(t, now, ticketClockSkew); err != nil {
		return err
	}
	payload, err := CanonicalResourceTicket(t)
	if err != nil {
		return err
	}
	if err := VerifyMessagePayload(rec.Signed, ChainDomain, ResourceTicketPurpose, chainID, payload, now); err != nil {
		return fmt.Errorf("%w: %v", ErrTicketBadSignature, err)
	}
	return nil
}

// validateTicketShape checks the fields that do not depend on a signature.
func validateTicketShape(t ResourceTicket) error {
	if t.Schema != ResourceTicketSchema {
		return ErrTicketSchema
	}
	if t.TicketID == "" {
		return ErrTicketID
	}
	if t.ExpiresAtUnix == 0 {
		return ErrTicketNoExpiry
	}
	if t.ExpiresAtUnix <= t.IssuedAtUnix {
		return ErrTicketExpired
	}
	if time.Duration(t.ExpiresAtUnix-t.IssuedAtUnix)*time.Second > MaxResourceTicketLifetime {
		return ErrTicketLifetime
	}
	return nil
}

// CheckResourceTicketWindow is the time check used by the gateway after the
// signature passes. It rejects a ticket that is expired at now, or that claims an
// issue time more than skew in the future.
func CheckResourceTicketWindow(t ResourceTicket, now time.Time, skew time.Duration) error {
	if now.Unix() >= t.ExpiresAtUnix {
		return ErrTicketExpired
	}
	if time.Unix(t.IssuedAtUnix, 0).After(now.Add(skew)) {
		return ErrTicketFuture
	}
	return nil
}

func isTrustedRoot(pub []byte, trusted [][]byte) bool {
	for _, k := range trusted {
		if len(k) > 0 && bytes.Equal(pub, k) {
			return true
		}
	}
	return false
}
