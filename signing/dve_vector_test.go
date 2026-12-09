package signing

import (
	"encoding/base64"
	"encoding/json"
	"os"
	"testing"
	"time"
)

// knirv.dve parity (D6A-1). Every case in testvectors/signing/knirv_dve_v1.json must
// give the same verdict here, in the Rust core (core/tests/dve_vectors.rs) and in the
// TypeScript package (npm-package/scripts/test-dve-vectors.mjs).

func TestDveDomainConstants(t *testing.T) {
	cases := []struct{ got, want string }{
		{DveDomain, "knirv.dve"},
		{PurposeDveEvidenceBundle, "evidence-bundle"},
		{PurposeDveValidationResult, "validation-result"},
		{PurposeDveErrorCommit, "error-commit"},
		{PurposeDveCapsule, "capsule"},
		{PurposeDveVisitCredential, "visit-credential"},
		{PurposeDveLeaseEvent, "lease-event"},
		{PurposeDveSessionPair, "session-pair"},
	}
	for _, c := range cases {
		if c.got != c.want {
			t.Errorf("constant = %q, want %q", c.got, c.want)
		}
	}
}

type dveVectorCase struct {
	Name          string `json:"name"`
	VerifyPurpose string `json:"verify_purpose"`
	Nonce         string `json:"nonce"`
	PayloadBase64 string `json:"payload_base64"`
	Expect        string `json:"expect"`
	Signed        struct {
		EnvelopeBase64  string `json:"envelope_base64"`
		PublicKeyBase64 string `json:"public_key_base64"`
		Address         string `json:"address"`
		SignatureBase64 string `json:"signature_base64"`
	} `json:"signed"`
}

type dveVector struct {
	Domain  string          `json:"domain"`
	ChainID string          `json:"chain_id"`
	NowUnix int64           `json:"now_unix"`
	Cases   []dveVectorCase `json:"cases"`
}

func TestDveVectors(t *testing.T) {
	data, err := os.ReadFile("../../testvectors/signing/knirv_dve_v1.json")
	if err != nil {
		t.Fatalf("read vector: %v", err)
	}
	var v dveVector
	if err := json.Unmarshal(data, &v); err != nil {
		t.Fatalf("decode vector: %v", err)
	}
	now := time.Unix(v.NowUnix, 0)
	for _, c := range v.Cases {
		t.Run(c.Name, func(t *testing.T) {
			env, err := base64.StdEncoding.DecodeString(c.Signed.EnvelopeBase64)
			if err != nil {
				t.Fatal(err)
			}
			pub, err := base64.StdEncoding.DecodeString(c.Signed.PublicKeyBase64)
			if err != nil {
				t.Fatal(err)
			}
			sig, err := base64.StdEncoding.DecodeString(c.Signed.SignatureBase64)
			if err != nil {
				t.Fatal(err)
			}
			payload, err := base64.StdEncoding.DecodeString(c.PayloadBase64)
			if err != nil {
				t.Fatal(err)
			}
			msg := SignedMessage{Envelope: env, Signature: sig, PublicKey: pub, Address: c.Signed.Address}
			err = VerifyMessage(msg, v.Domain, c.VerifyPurpose, v.ChainID, c.Nonce, now)
			if err == nil {
				err = VerifyMessagePayload(msg, v.Domain, c.VerifyPurpose, v.ChainID, payload, now)
			}
			switch c.Expect {
			case "accept":
				if err != nil {
					t.Fatalf("expected accept, got %v", err)
				}
			case "reject":
				if err == nil {
					t.Fatalf("expected reject, verified")
				}
			default:
				t.Fatalf("unknown expect %q", c.Expect)
			}
		})
	}
}
