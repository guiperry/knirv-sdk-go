package signing

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"testing"
	"time"
)

// TestResourceTicketV2Vectors: every case in testvectors/signing/resource_ticket_v2.json
// must give the same code here as in core/tests/resource_ticket_v2_vectors.rs and in
// npm-package/src/resourceTicketV2.test.ts.
type v2Case struct {
	Name         string                 `json:"name"`
	ChainID      string                 `json:"chain_id"`
	TrustedRoots []string               `json:"trusted_roots_base64"`
	MinEpoch     uint64                 `json:"min_epoch"`
	NowUnix      int64                  `json:"now_unix"`
	Expect       string                 `json:"expect"`
	Record       ResourceTicketRecordV2 `json:"record"`
	Canonical    string                 `json:"canonical_base64"`
}

type v2Vectors struct {
	Domain        string   `json:"domain"`
	Purpose       string   `json:"purpose"`
	TicketSchema  string   `json:"ticket_schema"`
	MaxSpendDigit int      `json:"max_spend_digits"`
	Cases         []v2Case `json:"cases"`
}

var v2ErrorCodes = []struct {
	err  error
	code string
}{
	{ErrTicketSchema, "ticket_schema"},
	{ErrTicketUnsigned, "ticket_unsigned"},
	{ErrTicketWrongSigner, "ticket_wrong_signer"},
	{ErrTicketBadSignature, "ticket_bad_signature"},
	{ErrTicketNoExpiry, "ticket_no_expiry"},
	{ErrTicketLifetime, "ticket_lifetime"},
	{ErrTicketExpired, "ticket_expired"},
	{ErrTicketFuture, "ticket_future"},
	{ErrTicketEpoch, "ticket_epoch"},
	{ErrTicketNoTrustRoot, "ticket_no_trust_root"},
	{ErrTicketID, "ticket_id"},
	{ErrTicketMaxSpend, "ticket_max_spend"},
}

func codeOfV2(err error) string {
	if err == nil {
		return "ok"
	}
	for _, p := range v2ErrorCodes {
		if errors.Is(err, p.err) {
			return p.code
		}
	}
	return "unmapped: " + err.Error()
}

func TestResourceTicketV2Vectors(t *testing.T) {
	raw, err := os.ReadFile("../../testvectors/signing/resource_ticket_v2.json")
	if err != nil {
		t.Fatal(err)
	}
	var file v2Vectors
	if err := json.Unmarshal(raw, &file); err != nil {
		t.Fatal(err)
	}
	if file.TicketSchema != ResourceTicketSchemaV2 || file.MaxSpendDigit != MaxSpendNRNDigits {
		t.Fatalf("vector constants differ: schema %q digits %d", file.TicketSchema, file.MaxSpendDigit)
	}
	if len(file.Cases) < 25 {
		t.Fatalf("expected the full case list, got %d", len(file.Cases))
	}
	for _, c := range file.Cases {
		var roots [][]byte
		for _, r := range c.TrustedRoots {
			key, err := base64.StdEncoding.DecodeString(r)
			if err != nil {
				t.Fatalf("%s: root key: %v", c.Name, err)
			}
			roots = append(roots, key)
		}
		got := codeOfV2(VerifyResourceTicketV2(c.Record, roots, c.ChainID, c.MinEpoch, time.Unix(c.NowUnix, 0)))
		if got != c.Expect {
			t.Errorf("%s: got %s, want %s", c.Name, got, c.Expect)
		}
		if c.Canonical != "" {
			want, err := base64.StdEncoding.DecodeString(c.Canonical)
			if err != nil {
				t.Fatal(err)
			}
			canon, err := CanonicalResourceTicketV2(c.Record.Ticket)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(canon, want) {
				t.Errorf("%s: canonical bytes differ from the vector", c.Name)
			}
		}
	}
}

func TestValidMaxSpendNRN(t *testing.T) {
	for _, ok := range []string{"1", "18446744073709551616", "99999999999999999999"} {
		if !ValidMaxSpendNRN(ok) {
			t.Errorf("%q must be accepted", ok)
		}
	}
	for _, bad := range []string{"", "0", "0100", "123456789012345678901", "1e3", "-5", "1.5", " 1"} {
		if ValidMaxSpendNRN(bad) {
			t.Errorf("%q must be refused", bad)
		}
	}
}
