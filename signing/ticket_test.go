package signing

import (
	"bytes"
	"errors"
	"testing"
	"time"
)

const rtChain = "knirv-test-1"

// rtKey returns a 32-byte secp256k1 scalar filled with b (well below the curve order).
func rtKey(b byte) []byte { return bytes.Repeat([]byte{b}, 32) }

func rtPub(t *testing.T, priv []byte) []byte {
	t.Helper()
	s, err := NewLocalSigner(priv)
	if err != nil {
		t.Fatalf("NewLocalSigner: %v", err)
	}
	return s.PublicKey()
}

func rtTicket(now time.Time, ttl time.Duration) ResourceTicket {
	return NewResourceTicket(ResourceTicket{
		TicketID:     "tkt-0001",
		Resource:     "knirv://cortex/c1/stem/s1",
		Action:       "invoke",
		CortexID:     "c1",
		GrantID:      "g1",
		ConnectionID: "conn-1",
		HolderPubKey: "02aa",
		Audience:     "gateway",
		MaxSpendNRN:  100,
		MaxUses:      3,
		RootEpoch:    7,
	}, now, now.Add(ttl))
}

func TestResourceTicketRoundTrip(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	priv := rtKey(0x11)
	pub := rtPub(t, priv)
	rec, err := SignResourceTicket(priv, rtChain, rtTicket(now, time.Minute))
	if err != nil {
		t.Fatalf("SignResourceTicket: %v", err)
	}
	if err := VerifyResourceTicket(rec, [][]byte{pub}, rtChain, 0, now); err != nil {
		t.Fatalf("VerifyResourceTicket: %v", err)
	}
}

func TestResourceTicketTamperedFieldFails(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	priv := rtKey(0x11)
	pub := rtPub(t, priv)
	rec, err := SignResourceTicket(priv, rtChain, rtTicket(now, time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	rec.Ticket.MaxSpendNRN = 1_000_000 // stolen-ticket edit after signing
	if err := VerifyResourceTicket(rec, [][]byte{pub}, rtChain, 0, now); !errors.Is(err, ErrTicketBadSignature) {
		t.Fatalf("tampered ticket: got %v, want ErrTicketBadSignature", err)
	}
}

func TestResourceTicketReboundConnectionFails(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	priv := rtKey(0x11)
	pub := rtPub(t, priv)
	rec, err := SignResourceTicket(priv, rtChain, rtTicket(now, time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	rec.Ticket.ConnectionID = "conn-2" // connection_id is signed: a holder cannot rebind
	if err := VerifyResourceTicket(rec, [][]byte{pub}, rtChain, 0, now); !errors.Is(err, ErrTicketBadSignature) {
		t.Fatalf("rebound connection: got %v, want ErrTicketBadSignature", err)
	}
}

func TestResourceTicketWrongSignerRefused(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	priv := rtKey(0x11)
	other := rtPub(t, rtKey(0x22))
	rec, err := SignResourceTicket(priv, rtChain, rtTicket(now, time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyResourceTicket(rec, [][]byte{other}, rtChain, 0, now); !errors.Is(err, ErrTicketWrongSigner) {
		t.Fatalf("wrong signer: got %v, want ErrTicketWrongSigner", err)
	}
}

func TestResourceTicketFailsClosedWithNoRoots(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	rec, err := SignResourceTicket(rtKey(0x11), rtChain, rtTicket(now, time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyResourceTicket(rec, nil, rtChain, 0, now); !errors.Is(err, ErrTicketNoTrustRoot) {
		t.Fatalf("no roots: got %v, want ErrTicketNoTrustRoot", err)
	}
}

func TestResourceTicketNoExpiryRefused(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	tk := rtTicket(now, time.Minute)
	tk.ExpiresAtUnix = 0
	if _, err := SignResourceTicket(rtKey(0x11), rtChain, tk); !errors.Is(err, ErrTicketNoExpiry) {
		t.Fatalf("no expiry: got %v, want ErrTicketNoExpiry", err)
	}
}

func TestResourceTicketLifetimeCapped(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	if _, err := SignResourceTicket(rtKey(0x11), rtChain, rtTicket(now, 10*time.Minute)); !errors.Is(err, ErrTicketLifetime) {
		t.Fatalf("10m lifetime: got %v, want ErrTicketLifetime", err)
	}
}

func TestResourceTicketExpiredRefused(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	priv := rtKey(0x11)
	pub := rtPub(t, priv)
	rec, err := SignResourceTicket(priv, rtChain, rtTicket(now, time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyResourceTicket(rec, [][]byte{pub}, rtChain, 0, now.Add(2*time.Minute)); !errors.Is(err, ErrTicketExpired) {
		t.Fatalf("expired: got %v, want ErrTicketExpired", err)
	}
}

func TestResourceTicketFutureIssueRefused(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	priv := rtKey(0x11)
	pub := rtPub(t, priv)
	rec, err := SignResourceTicket(priv, rtChain, rtTicket(now.Add(time.Hour), time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyResourceTicket(rec, [][]byte{pub}, rtChain, 0, now); !errors.Is(err, ErrTicketFuture) {
		t.Fatalf("future issue: got %v, want ErrTicketFuture", err)
	}
}

func TestResourceTicketStaleEpochRefused(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	priv := rtKey(0x11)
	pub := rtPub(t, priv)
	rec, err := SignResourceTicket(priv, rtChain, rtTicket(now, time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyResourceTicket(rec, [][]byte{pub}, rtChain, 8, now); !errors.Is(err, ErrTicketEpoch) {
		t.Fatalf("stale epoch: got %v, want ErrTicketEpoch", err)
	}
}
