package signing

// Resource tickets v2 (T-5, OQ-28 A). Schema knirv.resource_ticket.v2 carries
// MaxSpendNRN as a decimal string (1 to 20 ASCII digits, no leading zero, never
// zero), so the limit is not capped by uint64. v1 is unchanged: v1 records keep
// verifying until their own ExpiresAtUnix. Mirrors core/src/signing.rs and
// npm-package/src/signing.ts. testvectors/signing/resource_ticket_v2.json is
// verified by all three.

import (
	"encoding/json"
	"errors"
	"fmt"
	"time"
)

const (
	// ResourceTicketSchemaV2 tags the v2 ticket record.
	ResourceTicketSchemaV2 = "knirv.resource_ticket.v2"
	// MaxSpendNRNDigits is the longest accepted decimal form of MaxSpendNRN.
	MaxSpendNRNDigits = 20
)

// ErrTicketMaxSpend is returned when a v2 ticket's max_spend_nrn is not a positive
// decimal of at most MaxSpendNRNDigits digits (Rust: ResourceTicketFailure::MaxSpend).
var ErrTicketMaxSpend = errors.New("signing: resource ticket max_spend_nrn is not a positive decimal of at most 20 digits")

// ResourceTicketV2 is the v2 signed payload. Field order and JSON names match
// ResourceTicket, except MaxSpendNRN, which is a decimal string.
type ResourceTicketV2 struct {
	Schema        string `json:"schema"`
	TicketID      string `json:"ticket_id"`
	Resource      string `json:"resource"`
	Action        string `json:"action"`
	CortexID      string `json:"cortex_id,omitempty"`
	GrantID       string `json:"grant_id,omitempty"`
	ConnectionID  string `json:"connection_id,omitempty"`
	HolderPubKey  string `json:"holder_pubkey"`
	Audience      string `json:"audience"`
	MaxSpendNRN   string `json:"max_spend_nrn"`
	MaxUses       uint32 `json:"max_uses"`
	RootEpoch     uint64 `json:"root_epoch"`
	IssuedAtUnix  int64  `json:"issued_at"`
	ExpiresAtUnix int64  `json:"expires_at"`
}

// ResourceTicketRecordV2 is the transported v2 form: the ticket plus the root's
// signed envelope. The envelope payload must equal CanonicalResourceTicketV2(Ticket).
type ResourceTicketRecordV2 struct {
	Ticket ResourceTicketV2 `json:"ticket"`
	Signed SignedMessage    `json:"signed"`
}

// ValidMaxSpendNRN reports whether s is a positive decimal of at most
// MaxSpendNRNDigits ASCII digits with no leading zero.
func ValidMaxSpendNRN(s string) bool {
	return len(s) >= 1 && len(s) <= MaxSpendNRNDigits && s[0] != '0' && isAllDigits(s)
}

func isAllDigits(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// CanonicalResourceTicketV2 returns the bytes the root signs for a v2 ticket:
// json.Marshal of ResourceTicketV2 (fixed field order, omitempty ids left out).
func CanonicalResourceTicketV2(t ResourceTicketV2) ([]byte, error) {
	return json.Marshal(t)
}

// ticketLifetimeCheckV2 is the expiry and lifetime check, in the v1 order.
func ticketLifetimeCheckV2(issuedAtUnix, expiresAtUnix int64) error {
	if expiresAtUnix == 0 {
		return ErrTicketNoExpiry
	}
	if expiresAtUnix <= issuedAtUnix {
		return ErrTicketExpired
	}
	if time.Duration(expiresAtUnix-issuedAtUnix)*time.Second > MaxResourceTicketLifetime {
		return ErrTicketLifetime
	}
	return nil
}

// validateTicketShapeV2 is the issuing-side shape check.
func validateTicketShapeV2(t ResourceTicketV2) error {
	if t.Schema != ResourceTicketSchemaV2 {
		return ErrTicketSchema
	}
	if t.TicketID == "" {
		return ErrTicketID
	}
	if !ValidMaxSpendNRN(t.MaxSpendNRN) {
		return ErrTicketMaxSpend
	}
	return ticketLifetimeCheckV2(t.IssuedAtUnix, t.ExpiresAtUnix)
}

// ResourceTicketEnvelopeV2 builds the envelope a root signer must sign for a v2 ticket.
func ResourceTicketEnvelopeV2(chainID string, t ResourceTicketV2) (MessageEnvelope, error) {
	if err := validateTicketShapeV2(t); err != nil {
		return MessageEnvelope{}, err
	}
	payload, err := CanonicalResourceTicketV2(t)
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

// SignResourceTicketV2 is the in-process root step for a v2 ticket.
func SignResourceTicketV2(rootPriv []byte, chainID string, t ResourceTicketV2) (ResourceTicketRecordV2, error) {
	env, err := ResourceTicketEnvelopeV2(chainID, t)
	if err != nil {
		return ResourceTicketRecordV2{}, err
	}
	signed, err := SignMessage(rootPriv, env)
	if err != nil {
		return ResourceTicketRecordV2{}, fmt.Errorf("signing: sign resource ticket: %w", err)
	}
	return ResourceTicketRecordV2{Ticket: t, Signed: signed}, nil
}

// VerifyResourceTicketV2 checks a v2 record against the trusted root keys. Fail
// closed, in this order: non-empty trust set, schema, ticket id, signature present,
// signer in the trust set, max_spend_nrn format, expiry present, lifetime cap, root
// epoch at or above minEpoch, not expired, not issued in the future, and the
// envelope signature over exactly the canonical bytes of this ticket. Like v1, it
// does not check single use, scope, audience or connection binding.
func VerifyResourceTicketV2(rec ResourceTicketRecordV2, trustedRoots [][]byte, chainID string, minEpoch uint64, now time.Time) error {
	if len(trustedRoots) == 0 {
		return ErrTicketNoTrustRoot
	}
	t := rec.Ticket
	if t.Schema != ResourceTicketSchemaV2 {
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
	if !ValidMaxSpendNRN(t.MaxSpendNRN) {
		return ErrTicketMaxSpend
	}
	if err := ticketLifetimeCheckV2(t.IssuedAtUnix, t.ExpiresAtUnix); err != nil {
		return err
	}
	if t.RootEpoch < minEpoch {
		return ErrTicketEpoch
	}
	if now.Unix() >= t.ExpiresAtUnix {
		return ErrTicketExpired
	}
	if time.Unix(t.IssuedAtUnix, 0).After(now.Add(ticketClockSkew)) {
		return ErrTicketFuture
	}
	payload, err := CanonicalResourceTicketV2(t)
	if err != nil {
		return err
	}
	if err := VerifyMessagePayload(rec.Signed, ChainDomain, ResourceTicketPurpose, chainID, payload, now); err != nil {
		return fmt.Errorf("%w: %v", ErrTicketBadSignature, err)
	}
	return nil
}
