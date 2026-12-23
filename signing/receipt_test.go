package signing

import (
	"errors"
	"strings"
	"testing"
	"time"
)

func drReceipt(now time.Time, pub []byte) DeliveryReceipt {
	return NewDeliveryReceipt(DeliveryReceipt{
		ReceiptID:       "rcpt-0001",
		TicketID:        "tkt-0001",
		ConnectionID:    "conn-1",
		Resource:        "knirv://cortex/c1/stem/s1",
		Action:          "invoke",
		CallID:          "call-1",
		AmountBaseUnits: "1500",
	}, now, pub)
}

func drSigned(t *testing.T, now time.Time) (DeliveryReceiptRecord, []byte, []byte) {
	t.Helper()
	priv := rtKey(0x22)
	pub := rtPub(t, priv)
	rec, err := SignDeliveryReceipt(priv, rtChain, drReceipt(now, pub))
	if err != nil {
		t.Fatalf("SignDeliveryReceipt: %v", err)
	}
	return rec, priv, pub
}

func TestDeliveryReceiptRoundTrip(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	rec, _, pub := drSigned(t, now)
	if err := VerifyDeliveryReceipt(rec, pub, rtChain, now.Add(time.Minute)); err != nil {
		t.Fatalf("VerifyDeliveryReceipt: %v", err)
	}
}

func TestDeliveryReceiptTamperedFieldFails(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	rec, _, pub := drSigned(t, now)
	rec.Receipt.AmountBaseUnits = "9999"
	err := VerifyDeliveryReceipt(rec, pub, rtChain, now)
	if !errors.Is(err, ErrReceiptBadSignature) {
		t.Fatalf("want ErrReceiptBadSignature, got %v", err)
	}
}

func TestDeliveryReceiptProviderKeyFromReceiptIgnored(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	rec, _, _ := drSigned(t, now)
	other := rtPub(t, rtKey(0x33))
	// The receipt names its own (valid) key, but the caller trusts a different one.
	if err := VerifyDeliveryReceipt(rec, other, rtChain, now); !errors.Is(err, ErrReceiptWrongProvider) {
		t.Fatalf("want ErrReceiptWrongProvider, got %v", err)
	}
}

func TestDeliveryReceiptNoExpectedProviderFailsClosed(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	rec, _, _ := drSigned(t, now)
	if err := VerifyDeliveryReceipt(rec, nil, rtChain, now); !errors.Is(err, ErrReceiptNoProvider) {
		t.Fatalf("want ErrReceiptNoProvider, got %v", err)
	}
}

func TestDeliveryReceiptSignerMustMatchProviderField(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	priv := rtKey(0x22)
	otherPub := rtPub(t, rtKey(0x33))
	if _, err := SignDeliveryReceipt(priv, rtChain, drReceipt(now, otherPub)); !errors.Is(err, ErrReceiptWrongProvider) {
		t.Fatalf("want ErrReceiptWrongProvider, got %v", err)
	}
}

func TestDeliveryReceiptWrongChainFails(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	rec, _, pub := drSigned(t, now)
	if err := VerifyDeliveryReceipt(rec, pub, "other-chain", now); !errors.Is(err, ErrReceiptBadSignature) {
		t.Fatalf("want ErrReceiptBadSignature, got %v", err)
	}
}

func TestDeliveryReceiptWindow(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	rec, _, pub := drSigned(t, now)
	if err := VerifyDeliveryReceipt(rec, pub, rtChain, now.Add(MaxDeliveryReceiptAge)); !errors.Is(err, ErrReceiptExpired) {
		t.Fatalf("at max age: want ErrReceiptExpired, got %v", err)
	}
	if err := VerifyDeliveryReceipt(rec, pub, rtChain, now.Add(-time.Minute)); !errors.Is(err, ErrReceiptFuture) {
		t.Fatalf("future: want ErrReceiptFuture, got %v", err)
	}
	if err := VerifyDeliveryReceipt(rec, pub, rtChain, now.Add(-receiptClockSkew)); err != nil {
		t.Fatalf("inside skew: %v", err)
	}
}

func TestDeliveryReceiptUnsignedAndSchema(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	rec, _, pub := drSigned(t, now)
	u := rec
	u.Signed.Signature = nil
	if err := VerifyDeliveryReceipt(u, pub, rtChain, now); !errors.Is(err, ErrReceiptUnsigned) {
		t.Fatalf("want ErrReceiptUnsigned, got %v", err)
	}
	s := rec
	s.Receipt.Schema = "knirv.delivery_receipt.v0"
	if err := VerifyDeliveryReceipt(s, pub, rtChain, now); !errors.Is(err, ErrReceiptSchema) {
		t.Fatalf("want ErrReceiptSchema, got %v", err)
	}
}

func TestDeliveryReceiptAmountCanonical(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	priv := rtKey(0x22)
	pub := rtPub(t, priv)
	bad := []string{"", "-1", "+1", "01", "1.5", "1e3", " 1", "1 ", "1,000", "０１", strings.Repeat("9", MaxAmountDigits+1)}
	for _, a := range bad {
		r := drReceipt(now, pub)
		r.AmountBaseUnits = a
		if _, err := SignDeliveryReceipt(priv, rtChain, r); !errors.Is(err, ErrReceiptAmount) {
			t.Errorf("amount %q: want ErrReceiptAmount, got %v", a, err)
		}
	}
	good := []string{"0", "1", "10", "18446744073709551616", strings.Repeat("9", MaxAmountDigits)}
	for _, a := range good {
		r := drReceipt(now, pub)
		r.AmountBaseUnits = a
		if _, err := SignDeliveryReceipt(priv, rtChain, r); err != nil {
			t.Errorf("amount %q: %v", a, err)
		}
	}
}

func TestDeliveryReceiptRequiredFields(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	priv := rtKey(0x22)
	pub := rtPub(t, priv)
	muts := map[string]func(*DeliveryReceipt){
		"ticket_id":     func(r *DeliveryReceipt) { r.TicketID = "" },
		"connection_id": func(r *DeliveryReceipt) { r.ConnectionID = "" },
		"resource":      func(r *DeliveryReceipt) { r.Resource = "" },
		"action":        func(r *DeliveryReceipt) { r.Action = "" },
		"call_id":       func(r *DeliveryReceipt) { r.CallID = "" },
	}
	for name, m := range muts {
		r := drReceipt(now, pub)
		m(&r)
		if _, err := SignDeliveryReceipt(priv, rtChain, r); !errors.Is(err, ErrReceiptFields) {
			t.Errorf("%s: want ErrReceiptFields, got %v", name, err)
		}
	}
	r := drReceipt(now, pub)
	r.ReceiptID = "has space"
	if _, err := SignDeliveryReceipt(priv, rtChain, r); !errors.Is(err, ErrReceiptID) {
		t.Errorf("receipt id: want ErrReceiptID, got %v", err)
	}
}

func TestDeliveryReceiptEnvelopeFields(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	pub := rtPub(t, rtKey(0x22))
	r := drReceipt(now, pub)
	env, err := DeliveryReceiptEnvelope(rtChain, r)
	if err != nil {
		t.Fatal(err)
	}
	if env.Domain != ChainDomain || env.Purpose != DeliveryReceiptPurpose || env.Nonce != r.ReceiptID {
		t.Fatalf("envelope domain/purpose/nonce wrong: %+v", env)
	}
	if env.IssuedAtUnix != r.DeliveredAtUnix || env.ExpiresAtUnix != r.DeliveredAtUnix+int64(MaxDeliveryReceiptAge/time.Second) {
		t.Fatalf("envelope window wrong: %+v", env)
	}
}
