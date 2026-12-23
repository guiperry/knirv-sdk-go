package signing

// Delivery receipts (T-235 K0). A delivery receipt is signed by the resource's
// listener (the provider) after it serves one call. The payment Oracle verifies it
// before it captures spend. It travels in the same SDK message envelope as a
// resource ticket: domain ChainDomain, purpose "delivery-receipt", nonce = receipt_id.
//
// K0 checks only what the receipt can prove alone: schema, field shape, the amount
// string, the time window, and that the signer is the provider key the CALLER
// supplies (taken from the resource directory or a static allow-list, never from
// the receipt). Matching the ticket, the connection and the remaining spend is K1.

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

const (
	// DeliveryReceiptSchema tags the stored receipt record.
	DeliveryReceiptSchema = "knirv.delivery_receipt.v1"
	// DeliveryReceiptPurpose is the envelope purpose label. It is new and needs
	// owner confirmation (same status as "stem-grant" and "resource-ticket").
	DeliveryReceiptPurpose = "delivery-receipt"
	// MaxDeliveryReceiptAge is how long after DeliveredAtUnix the receipt envelope
	// stays valid. It bounds replay of an old receipt; the dispute window is a
	// separate K2 setting. Owner-confirmable.
	MaxDeliveryReceiptAge = 24 * time.Hour
	// MaxAmountDigits caps amount_base_units (no uint64 ceiling; 78 digits holds 2^256).
	MaxAmountDigits = 78
	// receiptClockSkew is how far ahead of the verifier's clock a delivery time may be.
	receiptClockSkew = 30 * time.Second
)

var (
	ErrReceiptSchema        = errors.New("signing: unknown delivery receipt schema")
	ErrReceiptID            = errors.New("signing: delivery receipt has no valid receipt id")
	ErrReceiptUnsigned      = errors.New("signing: delivery receipt has no signature")
	ErrReceiptNoProvider    = errors.New("signing: no expected provider key supplied (fail closed)")
	ErrReceiptWrongProvider = errors.New("signing: delivery receipt signer is not the expected provider key")
	ErrReceiptBadSignature  = errors.New("signing: delivery receipt signature does not verify over this receipt")
	ErrReceiptAmount        = errors.New("signing: delivery receipt amount is not a canonical decimal string")
	ErrReceiptFields        = errors.New("signing: delivery receipt is missing a required field")
	ErrReceiptExpired       = errors.New("signing: delivery receipt is older than the maximum age")
	ErrReceiptFuture        = errors.New("signing: delivery receipt delivery time is in the future")
)

// DeliveryReceipt is the signed payload. Field order is fixed by the struct.
type DeliveryReceipt struct {
	Schema          string `json:"schema"`
	ReceiptID       string `json:"receipt_id"`
	TicketID        string `json:"ticket_id"`
	ConnectionID    string `json:"connection_id"`
	Resource        string `json:"resource"`
	Action          string `json:"action"`
	CallID          string `json:"call_id"`
	AmountBaseUnits string `json:"amount_base_units"`
	DeliveredAtUnix int64  `json:"delivered_at"`
	Provider        string `json:"provider"`
}

// DeliveryReceiptRecord is the transported form: the receipt plus the provider's
// signed envelope. The envelope payload must equal CanonicalDeliveryReceipt(Receipt).
type DeliveryReceiptRecord struct {
	Receipt DeliveryReceipt `json:"receipt"`
	Signed  SignedMessage   `json:"signed"`
}

// NewDeliveryReceipt fills the schema tag, the delivery time and the provider key
// (hex of the compressed secp256k1 public key). It does not sign anything.
func NewDeliveryReceipt(r DeliveryReceipt, deliveredAt time.Time, providerPub []byte) DeliveryReceipt {
	r.Schema = DeliveryReceiptSchema
	r.DeliveredAtUnix = deliveredAt.Unix()
	r.Provider = hex.EncodeToString(providerPub)
	return r
}

// CanonicalDeliveryReceipt returns the bytes the provider signs for r.
func CanonicalDeliveryReceipt(r DeliveryReceipt) ([]byte, error) {
	return json.Marshal(r)
}

// DeliveryReceiptEnvelope builds the envelope a provider must sign. Providers that
// hold only a RemoteSigner call this and then RemoteSigner.SignMessage.
func DeliveryReceiptEnvelope(chainID string, r DeliveryReceipt) (MessageEnvelope, error) {
	if err := validateReceiptShape(r); err != nil {
		return MessageEnvelope{}, err
	}
	payload, err := CanonicalDeliveryReceipt(r)
	if err != nil {
		return MessageEnvelope{}, err
	}
	return MessageEnvelope{
		SchemaVersion: MessageSchemaVersion,
		Domain:        ChainDomain,
		Purpose:       DeliveryReceiptPurpose,
		ChainID:       chainID,
		Nonce:         r.ReceiptID,
		IssuedAtUnix:  r.DeliveredAtUnix,
		ExpiresAtUnix: r.DeliveredAtUnix + int64(MaxDeliveryReceiptAge/time.Second),
		Payload:       payload,
	}, nil
}

// SignDeliveryReceipt is the in-process provider step. The receipt's Provider must
// already be the hex of the public key behind providerPriv, or it is refused here.
func SignDeliveryReceipt(providerPriv []byte, chainID string, r DeliveryReceipt) (DeliveryReceiptRecord, error) {
	signer, err := NewLocalSigner(providerPriv)
	if err != nil {
		return DeliveryReceiptRecord{}, fmt.Errorf("signing: sign delivery receipt: %w", err)
	}
	if r.Provider != hex.EncodeToString(signer.PublicKey()) {
		return DeliveryReceiptRecord{}, ErrReceiptWrongProvider
	}
	env, err := DeliveryReceiptEnvelope(chainID, r)
	if err != nil {
		return DeliveryReceiptRecord{}, err
	}
	signed, err := SignMessage(providerPriv, env)
	if err != nil {
		return DeliveryReceiptRecord{}, fmt.Errorf("signing: sign delivery receipt: %w", err)
	}
	return DeliveryReceiptRecord{Receipt: r, Signed: signed}, nil
}

// VerifyDeliveryReceipt checks a record against the provider key the caller trusts
// for this resource. expectedProvider is the compressed public key from the
// directory record or the static allow-list; the receipt's own provider field is
// only compared to it, never trusted. Checks, fail closed: schema, expected key
// present, signature present, receipt shape, signer == expectedProvider ==
// receipt.provider, canonical payload match + signature over the envelope (SDK),
// delivery time not in the future, receipt not older than MaxDeliveryReceiptAge.
func VerifyDeliveryReceipt(rec DeliveryReceiptRecord, expectedProvider []byte, chainID string, now time.Time) error {
	r := rec.Receipt
	if r.Schema != DeliveryReceiptSchema {
		return ErrReceiptSchema
	}
	if len(expectedProvider) == 0 {
		return ErrReceiptNoProvider
	}
	if len(rec.Signed.Signature) == 0 || len(rec.Signed.Envelope) == 0 {
		return ErrReceiptUnsigned
	}
	if err := validateReceiptShape(r); err != nil {
		return err
	}
	if !bytes.Equal(rec.Signed.PublicKey, expectedProvider) || r.Provider != hex.EncodeToString(expectedProvider) {
		return ErrReceiptWrongProvider
	}
	if err := CheckDeliveryReceiptWindow(r, now, receiptClockSkew); err != nil {
		return err
	}
	payload, err := CanonicalDeliveryReceipt(r)
	if err != nil {
		return err
	}
	if err := VerifyMessagePayload(rec.Signed, ChainDomain, DeliveryReceiptPurpose, chainID, payload, now); err != nil {
		return fmt.Errorf("%w: %v", ErrReceiptBadSignature, err)
	}
	return nil
}

// validateReceiptShape checks the fields that do not depend on a signature.
func validateReceiptShape(r DeliveryReceipt) error {
	if r.Schema != DeliveryReceiptSchema {
		return ErrReceiptSchema
	}
	if r.ReceiptID == "" || len(r.ReceiptID) > 128 || strings.ContainsAny(r.ReceiptID, " \t\r\n") {
		return ErrReceiptID
	}
	if r.TicketID == "" || r.ConnectionID == "" || r.Resource == "" || r.Action == "" || r.CallID == "" || r.Provider == "" || r.DeliveredAtUnix <= 0 {
		return ErrReceiptFields
	}
	if !canonicalAmount(r.AmountBaseUnits) {
		return ErrReceiptAmount
	}
	return nil
}

// canonicalAmount: ASCII digits only, 1..MaxAmountDigits long, no leading zero
// unless the value is exactly "0". No sign, no spaces, no separators.
func canonicalAmount(s string) bool {
	if s == "" || len(s) > MaxAmountDigits {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return s == "0" || s[0] != '0'
}

// CheckDeliveryReceiptWindow rejects a receipt delivered more than skew in the
// future, or older than MaxDeliveryReceiptAge at now.
func CheckDeliveryReceiptWindow(r DeliveryReceipt, now time.Time, skew time.Duration) error {
	if time.Unix(r.DeliveredAtUnix, 0).After(now.Add(skew)) {
		return ErrReceiptFuture
	}
	if now.Unix() >= r.DeliveredAtUnix+int64(MaxDeliveryReceiptAge/time.Second) {
		return ErrReceiptExpired
	}
	return nil
}
