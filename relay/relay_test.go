package relay

import (
	"bufio"
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/guiperry/knirv-sdk-go/signing"
)

// Synthetic keys only. The root key is a fixed test scalar; holder keys are the
// per-session keys Dial makes.

const (
	tChain = "knirv-test-1"
	tConn  = "conn-1"
	tID    = "tkt-i2-1"
)

func tRootKey() []byte { return bytes.Repeat([]byte{0x44}, 32) }

func tTicket(t *testing.T, holderHex string) signing.ResourceTicketRecord {
	t.Helper()
	now := time.Now()
	rec, err := signing.SignResourceTicket(tRootKey(), tChain, signing.NewResourceTicket(signing.ResourceTicket{
		TicketID: tID, Resource: "knirv://cortex/c1/stem/s1", Action: "invoke", ConnectionID: tConn,
		HolderPubKey: holderHex, Audience: "gateway", MaxUses: 1, RootEpoch: 5,
	}, now, now.Add(time.Minute)))
	if err != nil {
		t.Fatalf("sign ticket: %v", err)
	}
	return rec
}

func tIssue(t *testing.T, held *[]string) TicketFunc {
	t.Helper()
	return func(_ context.Context, holderHex, _ string) (signing.ResourceTicketRecord, error) {
		if held != nil {
			*held = append(*held, holderHex)
		}
		return tTicket(t, holderHex), nil
	}
}

// capture listens once and returns the first line the client writes (the server
// never replies, so a Dial that waited for a reply would time out).
func capture(t *testing.T) (addr string, line <-chan string) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	ch := make(chan string, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			ch <- ""
			return
		}
		defer c.Close()
		_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
		l, _ := bufio.NewReader(c).ReadString('\n')
		ch <- l
	}()
	return ln.Addr().String(), ch
}

func dialCapture(t *testing.T, held *[]string) (string, net.Conn) {
	t.Helper()
	addr, ch := capture(t)
	// Dial does the holder-key, ticket and holder-proof work through the WASM core inside
	// this context. Under a loaded parallel run that takes several seconds, so the budget
	// is generous: the test checks the first line's shape, not the dial's latency.
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	c, err := Dial(ctx, addr, "dev-1", tIssue(t, held), WithChainID(tChain))
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	t.Cleanup(func() { c.Close() })
	return <-ch, c
}

func TestDialWritesFirstLine(t *testing.T) {
	var held []string
	line, _ := dialCapture(t, &held)
	if !strings.HasSuffix(line, "\n") || strings.Count(line, "\n") != 1 {
		t.Fatalf("want exactly one newline-terminated line, got %q", line)
	}
	var top map[string]json.RawMessage
	if err := json.Unmarshal([]byte(line), &top); err != nil {
		t.Fatalf("first line is not JSON: %v", err)
	}
	if len(top) != 2 || top["targetPeerId"] == nil || top["resourceAuth"] == nil {
		t.Fatalf("top-level members must be exactly targetPeerId and resourceAuth, got %v", keys(top))
	}
	var auth map[string]json.RawMessage
	if err := json.Unmarshal(top["resourceAuth"], &auth); err != nil {
		t.Fatal(err)
	}
	if len(auth) != 3 || auth["ticket"] == nil || auth["connectionId"] == nil || auth["holderProof"] == nil {
		t.Fatalf("resourceAuth members must be ticket, connectionId, holderProof, got %v", keys(auth))
	}
	if strings.Contains(strings.ToLower(line), "gatewaychallenge") {
		t.Fatal("the legacy gatewayChallengeTicket field is present")
	}
	var target, conn string
	_ = json.Unmarshal(top["targetPeerId"], &target)
	_ = json.Unmarshal(auth["connectionId"], &conn)
	if target != "dev-1" || conn != tConn {
		t.Fatalf("target=%q connectionId=%q", target, conn)
	}
	if len(held) != 1 || len(held[0]) != 66 {
		t.Fatalf("ticketFn must be asked once for a 66-hex compressed holder key, got %v", held)
	}
}

func keys(m map[string]json.RawMessage) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}

// The proof is signed by the holder key the ticketFn was given, under the gateway's
// domain and purpose, over (ticket_id, connection_id, nonce), and it verifies.
func TestDialHolderProofVerifies(t *testing.T) {
	var held []string
	line, _ := dialCapture(t, &held)
	var msg firstLine
	if err := json.Unmarshal([]byte(line), &msg); err != nil {
		t.Fatal(err)
	}
	p := msg.ResourceAuth.HolderProof
	if p.Nonce == "" || len(p.Signed.Signature) == 0 {
		t.Fatal("the first line carries no holder proof")
	}
	if hex.EncodeToString(p.Signed.PublicKey) != held[0] {
		t.Fatalf("the proof is signed by %x, not the holder key %s", p.Signed.PublicKey, held[0])
	}
	payload, err := HolderProofPayload(tID, tConn, p.Nonce)
	if err != nil {
		t.Fatal(err)
	}
	if err := signing.VerifyMessagePayload(p.Signed, signing.ChainDomain, HolderProofPurpose, tChain, payload, time.Now()); err != nil {
		t.Fatalf("holder proof does not verify: %v", err)
	}
	// Another chain, another connection or another nonce must not verify.
	if err := signing.VerifyMessagePayload(p.Signed, signing.ChainDomain, HolderProofPurpose, "other-chain", payload, time.Now()); err == nil {
		t.Fatal("proof verified for another chain")
	}
	other, _ := HolderProofPayload(tID, "conn-2", p.Nonce)
	if err := signing.VerifyMessagePayload(p.Signed, signing.ChainDomain, HolderProofPurpose, tChain, other, time.Now()); err == nil {
		t.Fatal("proof verified for another connection")
	}
	// The ticket line carries the ticket the function returned.
	if msg.ResourceAuth.Ticket.Ticket.HolderPubKey != held[0] {
		t.Fatal("ticket does not name the session holder key")
	}
}

func TestDialHolderKeyIsPerSession(t *testing.T) {
	var held []string
	dialCapture(t, &held)
	dialCapture(t, &held)
	if len(held) != 2 || held[0] == held[1] {
		t.Fatalf("two sessions must use two holder keys, got %v", held)
	}
}

func TestDialTicketErrorOpensNoConnection(t *testing.T) {
	dials := 0
	boom := errors.New("issuer down")
	_, err := Dial(context.Background(), "127.0.0.1:1", "dev-1",
		func(context.Context, string, string) (signing.ResourceTicketRecord, error) {
			return signing.ResourceTicketRecord{}, boom
		},
		WithChainID(tChain),
		WithDialer(func(context.Context, string, string) (net.Conn, error) { dials++; return nil, errors.New("dialed") }))
	if !errors.Is(err, boom) {
		t.Fatalf("want the ticket error, got %v", err)
	}
	if dials != 0 {
		t.Fatalf("Dial opened %d connection(s) before it had a ticket", dials)
	}
}

func TestDialRefusesBadArguments(t *testing.T) {
	ok := tIssue(t, nil)
	cases := []struct {
		name string
		fn   func() error
		want error
	}{
		{"no ticket fn", func() error { _, e := Dial(context.Background(), "a:1", "d", nil, WithChainID(tChain)); return e }, ErrNoTicketFunc},
		{"no address", func() error { _, e := Dial(context.Background(), "", "d", ok, WithChainID(tChain)); return e }, ErrNoAddress},
		{"no target", func() error { _, e := Dial(context.Background(), "a:1", "", ok, WithChainID(tChain)); return e }, ErrNoTarget},
		{"no chain id", func() error { _, e := Dial(context.Background(), "a:1", "d", ok); return e }, ErrNoChainID},
		{"ticket without id", func() error {
			_, e := Dial(context.Background(), "a:1", "d", func(context.Context, string, string) (signing.ResourceTicketRecord, error) {
				return signing.ResourceTicketRecord{}, nil
			}, WithChainID(tChain))
			return e
		}, ErrTicketNoID},
		{"ticket without connection", func() error {
			_, e := Dial(context.Background(), "a:1", "d", func(_ context.Context, h string, _ string) (signing.ResourceTicketRecord, error) {
				r := tTicket(t, h)
				r.Ticket.ConnectionID = ""
				return r, nil
			}, WithChainID(tChain))
			return e
		}, ErrTicketNoConn},
	}
	for _, c := range cases {
		if err := c.fn(); !errors.Is(err, c.want) {
			t.Errorf("%s: want %v, got %v", c.name, c.want, err)
		}
	}
}

// Dial must not judge the ticket's holder: a ticket for another key is sent as it is
// and the gateway refuses it (that is what the gateway end-to-end test relies on).
func TestDialSendsTicketForOtherHolderUnjudged(t *testing.T) {
	addr, ch := capture(t)
	other := hex.EncodeToString(append([]byte{0x02}, bytes.Repeat([]byte{0x11}, 32)...))
	c, err := Dial(context.Background(), addr, "dev-1", func(context.Context, string, string) (signing.ResourceTicketRecord, error) {
		return tTicket(t, other), nil
	}, WithChainID(tChain))
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer c.Close()
	var msg firstLine
	if err := json.Unmarshal([]byte(<-ch), &msg); err != nil || msg.ResourceAuth.Ticket.Ticket.HolderPubKey != other {
		t.Fatalf("the ticket was altered or not sent: %v", err)
	}
}

// A cancelled context costs nothing: the issuer is not asked and nothing is dialed.
func TestDialCancelledContextCostsNothing(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	tickets, dials := 0, 0
	_, err := Dial(ctx, "127.0.0.1:1", "dev-1",
		func(context.Context, string, string) (signing.ResourceTicketRecord, error) {
			tickets++
			return signing.ResourceTicketRecord{}, errors.New("must not be called")
		},
		WithChainID(tChain),
		WithDialer(func(context.Context, string, string) (net.Conn, error) { dials++; return nil, errors.New("dialed") }))
	if tickets != 0 || dials != 0 {
		t.Fatalf("a cancelled context asked the issuer %d time(s) and dialed %d time(s)", tickets, dials)
	}
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("want context.Canceled, got %v", err)
	}
}

// The context ends while the issuer works: the ticket is not used and nothing is dialed.
func TestDialContextCancelledInsideTicketFn(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	dials := 0
	_, err := Dial(ctx, "127.0.0.1:1", "dev-1",
		func(_ context.Context, h, _ string) (signing.ResourceTicketRecord, error) {
			cancel()
			return tTicket(t, h), nil
		},
		WithChainID(tChain),
		WithDialer(func(context.Context, string, string) (net.Conn, error) { dials++; return nil, errors.New("dialed") }))
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("want context.Canceled, got %v", err)
	}
	if dials != 0 {
		t.Fatalf("dialed %d time(s) after the context ended", dials)
	}
}

// The context deadline bounds the write of the first line, and the conn is closed on failure.
func TestDialWriteDeadlineFromContext(t *testing.T) {
	client, server := net.Pipe() // nobody reads server: a write blocks until its deadline
	defer server.Close()
	_ = tTicket(t, "") // warm the SDK core so signing is not inside the deadline
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	start := time.Now()
	_, err := Dial(ctx, "pipe", "dev-1", tIssue(t, nil), WithChainID(tChain),
		WithDialer(func(context.Context, string, string) (net.Conn, error) { return client, nil }))
	if err == nil || !strings.Contains(err.Error(), "write first line") {
		t.Fatalf("want the first-line write to fail, got %v", err)
	}
	if d := time.Since(start); d > 6*time.Second {
		t.Fatalf("the write was not bounded by the context deadline: %s", d)
	}
	_ = server.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, rerr := server.Read(make([]byte, 1)); rerr != io.EOF {
		t.Fatal("the failed connection was not closed")
	}
}

func TestDialDoesNotWaitForAReply(t *testing.T) {
	start := time.Now()
	dialCapture(t, nil) // the capture server never answers
	if d := time.Since(start); d > 3*time.Second {
		t.Fatalf("Dial took %s: it must return after the write, without reading", d)
	}
}

func TestHolderProofPurposeMatchesGateway(t *testing.T) {
	// GW internal/tunnel/resource_ticket.go:33 holderProofPurpose, lifetime :36.
	if HolderProofPurpose != "resource-ticket-holder" || HolderProofLifetime != 5*time.Minute {
		t.Fatalf("holder proof constants drifted from the gateway: %q %s", HolderProofPurpose, HolderProofLifetime)
	}
	got, err := HolderProofPayload("t", "c", "n")
	if err != nil || string(got) != `{"ticket_id":"t","connection_id":"c","nonce":"n"}` {
		t.Fatalf("holder claim bytes drifted: %s %v", got, err)
	}
}

func TestProofUsesClockOption(t *testing.T) {
	fixed := time.Unix(1_800_000_000, 0)
	addr, ch := capture(t)
	c, err := Dial(context.Background(), addr, "dev-1", tIssue(t, nil), WithChainID(tChain), WithClock(func() time.Time { return fixed }))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	var msg firstLine
	if err := json.Unmarshal([]byte(<-ch), &msg); err != nil {
		t.Fatal(err)
	}
	payload, _ := HolderProofPayload(tID, tConn, msg.ResourceAuth.HolderProof.Nonce)
	if err := signing.VerifyMessagePayload(msg.ResourceAuth.HolderProof.Signed, signing.ChainDomain, HolderProofPurpose, tChain, payload, fixed.Add(time.Minute)); err != nil {
		t.Fatalf("proof not valid at the injected clock: %v", err)
	}
	if err := signing.VerifyMessagePayload(msg.ResourceAuth.HolderProof.Signed, signing.ChainDomain, HolderProofPurpose, tChain, payload, fixed.Add(HolderProofLifetime+time.Second)); err == nil {
		t.Fatal("proof still valid after its lifetime")
	}
}
