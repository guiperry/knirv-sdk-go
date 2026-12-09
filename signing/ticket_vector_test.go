package signing

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"testing"
	"time"
)

// Resource ticket parity (M3). Every case in
// testvectors/signing/resource_ticket_v1.json must give the same result code here as
// in the Rust core (core/tests/resource_ticket_vectors.rs) and the TypeScript package
// (npm-package/scripts/test-resource-ticket.mjs).

type ticketVectorCase struct {
	Name               string               `json:"name"`
	ChainID            string               `json:"chain_id"`
	TrustedRootsBase64 []string             `json:"trusted_roots_base64"`
	MinEpoch           uint64               `json:"min_epoch"`
	NowUnix            int64                `json:"now_unix"`
	Expect             string               `json:"expect"`
	Record             ResourceTicketRecord `json:"record"`
	CanonicalBase64    string               `json:"canonical_base64"`
}

type ticketVectorFile struct {
	SchemaVersion       string             `json:"schema_version"`
	Domain              string             `json:"domain"`
	Purpose             string             `json:"purpose"`
	TicketSchema        string             `json:"ticket_schema"`
	MaxLifetimeSeconds  int64              `json:"max_lifetime_seconds"`
	ClockSkewSeconds    int64              `json:"clock_skew_seconds"`
	RootPrivateKeyHex   string             `json:"root_private_key_hex"`
	RootPublicKeyBase64 string             `json:"root_public_key_base64"`
	Cases               []ticketVectorCase `json:"cases"`
}

func loadTicketVectors(t *testing.T) ticketVectorFile {
	t.Helper()
	data, err := os.ReadFile("../../testvectors/signing/resource_ticket_v1.json")
	if err != nil {
		t.Fatal(err)
	}
	var file ticketVectorFile
	if err := json.Unmarshal(data, &file); err != nil {
		t.Fatalf("resource_ticket_v1.json: %v", err)
	}
	return file
}

// ticketVectorCode is the stable code the Rust and TypeScript verifiers report for
// the same refusal (ResourceTicketFailure::code / ResourceTicketCode).
func ticketVectorCode(err error) string {
	switch {
	case err == nil:
		return "ok"
	case errors.Is(err, ErrTicketSchema):
		return "ticket_schema"
	case errors.Is(err, ErrTicketUnsigned):
		return "ticket_unsigned"
	case errors.Is(err, ErrTicketWrongSigner):
		return "ticket_wrong_signer"
	case errors.Is(err, ErrTicketBadSignature):
		return "ticket_bad_signature"
	case errors.Is(err, ErrTicketNoExpiry):
		return "ticket_no_expiry"
	case errors.Is(err, ErrTicketLifetime):
		return "ticket_lifetime"
	case errors.Is(err, ErrTicketExpired):
		return "ticket_expired"
	case errors.Is(err, ErrTicketFuture):
		return "ticket_future"
	case errors.Is(err, ErrTicketEpoch):
		return "ticket_epoch"
	case errors.Is(err, ErrTicketNoTrustRoot):
		return "ticket_no_trust_root"
	case errors.Is(err, ErrTicketID):
		return "ticket_id"
	default:
		return "unmapped: " + err.Error()
	}
}

func (c ticketVectorCase) roots(t *testing.T) [][]byte {
	t.Helper()
	roots := make([][]byte, 0, len(c.TrustedRootsBase64))
	for _, encoded := range c.TrustedRootsBase64 {
		key, err := base64.StdEncoding.DecodeString(encoded)
		if err != nil {
			t.Fatalf("case %s: trusted root: %v", c.Name, err)
		}
		roots = append(roots, key)
	}
	return roots
}

func (c ticketVectorCase) code(t *testing.T) string {
	t.Helper()
	return ticketVectorCode(VerifyResourceTicket(c.Record, c.roots(t), c.ChainID, c.MinEpoch, time.Unix(c.NowUnix, 0)))
}

func TestResourceTicketVectors(t *testing.T) {
	file := loadTicketVectors(t)
	if file.SchemaVersion != "knirv.testvector.resource_ticket.v1" {
		t.Fatalf("schema_version = %q", file.SchemaVersion)
	}
	if file.Domain != ChainDomain || file.Purpose != ResourceTicketPurpose || file.TicketSchema != ResourceTicketSchema {
		t.Fatalf("vector domain/purpose/schema = %s/%s/%s", file.Domain, file.Purpose, file.TicketSchema)
	}
	if time.Duration(file.MaxLifetimeSeconds)*time.Second != MaxResourceTicketLifetime {
		t.Fatalf("max_lifetime_seconds = %d, Go cap is %s", file.MaxLifetimeSeconds, MaxResourceTicketLifetime)
	}
	if time.Duration(file.ClockSkewSeconds)*time.Second != ticketClockSkew {
		t.Fatalf("clock_skew_seconds = %d, Go skew is %s", file.ClockSkewSeconds, ticketClockSkew)
	}
	if len(file.Cases) < 20 {
		t.Fatalf("expected the full case list, got %d", len(file.Cases))
	}
	for _, c := range file.Cases {
		t.Run(c.Name, func(t *testing.T) {
			if got := c.code(t); got != c.Expect {
				t.Fatalf("got %s, want %s", got, c.Expect)
			}
		})
	}
}

// TestResourceTicketVectorAcceptanceCases pins the refusals the M3 acceptance names,
// by name, so a renamed or dropped case cannot pass silently.
func TestResourceTicketVectorAcceptanceCases(t *testing.T) {
	file := loadTicketVectors(t)
	want := map[string]string{
		"valid":          "ok",
		"expired":        "ticket_expired",
		"wrong_audience": "ticket_bad_signature",
		"untrusted_root": "ticket_wrong_signer",
		"old_epoch":      "ticket_epoch",
	}
	seen := 0
	for _, c := range file.Cases {
		expect, ok := want[c.Name]
		if !ok {
			continue
		}
		seen++
		if got := c.code(t); got != expect {
			t.Errorf("%s: got %s, want %s", c.Name, got, expect)
		}
	}
	if seen != len(want) {
		t.Fatalf("found %d of the %d acceptance cases", seen, len(want))
	}
}

// TestResourceTicketVectorIsWhatGoSigns proves the vector records are Go-signed
// tickets: the canonical bytes are CanonicalResourceTicket's, and SignResourceTicket
// with the vector's test key reproduces the envelope, signature, public key and
// address byte for byte (signing is deterministic: RFC 6979, low-S).
func TestResourceTicketVectorIsWhatGoSigns(t *testing.T) {
	file := loadTicketVectors(t)
	rootPriv, err := hex.DecodeString(file.RootPrivateKeyHex)
	if err != nil {
		t.Fatal(err)
	}
	rootPub, err := base64.StdEncoding.DecodeString(file.RootPublicKeyBase64)
	if err != nil {
		t.Fatal(err)
	}
	checked := 0
	for _, c := range file.Cases {
		if c.CanonicalBase64 == "" {
			continue
		}
		checked++
		want, err := base64.StdEncoding.DecodeString(c.CanonicalBase64)
		if err != nil {
			t.Fatalf("case %s: canonical_base64: %v", c.Name, err)
		}
		got, err := CanonicalResourceTicket(c.Record.Ticket)
		if err != nil {
			t.Fatalf("case %s: canonical: %v", c.Name, err)
		}
		if !bytes.Equal(got, want) {
			t.Fatalf("case %s: canonical bytes differ:\n got  %s\n want %s", c.Name, got, want)
		}
		rec, err := SignResourceTicket(rootPriv, c.ChainID, c.Record.Ticket)
		if err != nil {
			t.Fatalf("case %s: SignResourceTicket: %v", c.Name, err)
		}
		if !bytes.Equal(rec.Signed.Envelope, c.Record.Signed.Envelope) {
			t.Fatalf("case %s: envelope differs from the vector", c.Name)
		}
		if !bytes.Equal(rec.Signed.Signature, c.Record.Signed.Signature) {
			t.Fatalf("case %s: signature differs from the vector", c.Name)
		}
		if !bytes.Equal(rec.Signed.PublicKey, c.Record.Signed.PublicKey) || !bytes.Equal(rec.Signed.PublicKey, rootPub) {
			t.Fatalf("case %s: public key differs from the vector", c.Name)
		}
		if rec.Signed.Address != c.Record.Signed.Address {
			t.Fatalf("case %s: address %s, vector has %s", c.Name, rec.Signed.Address, c.Record.Signed.Address)
		}
	}
	if checked < 2 {
		t.Fatalf("expected at least two signable cases, got %d", checked)
	}
}
