// Package relay is the SDK client for the KNIRV public relay (T-232 I2).
//
// Dial makes a per-session holder key in memory, asks the caller's TicketFunc for a
// root-signed resource ticket naming that key, signs a holder proof with the SDK
// canonical envelope, and writes the one first line the gateway reads:
//
//	{"targetPeerId": ..., "resourceAuth": {"ticket": ..., "connectionId": ..., "holderProof": {"nonce": ..., "signed": ...}}}
//
// It writes nothing else, reads nothing, and returns the open connection. It never
// writes the removed legacy gatewayChallengeTicket field. The gateway is the only
// verifier: Dial does not pre-judge the ticket beyond what it needs to build the line.
//
// The holder key is made in memory, never logged and never returned; it is zeroed in
// this package's copy on return (best effort: the SDK signer may hold its own copy).
//
// The context bounds the dial and, when it has a deadline, the write of the first
// line. A context without a deadline does not bound a write that blocks forever.
//
// Clock: the holder proof's issue time is this client's clock. The SDK core accepts an
// issue time a little ahead of the verifier's clock, so a client clock far ahead of the
// gateway's gets the gateway's single "Resource ticket refused" line.
package relay

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"time"

	"github.com/guiperry/knirv-sdk-go/signing"
)

const (
	// HolderProofPurpose labels the holder proof envelope. It is the value of the
	// gateway's unexported holderProofPurpose (GW internal/tunnel/resource_ticket.go:33);
	// TestHolderProofPurposeMatchesGateway pins it and the gateway's own gate accepts it.
	HolderProofPurpose = "resource-ticket-holder"
	// HolderProofLifetime is how long a holder proof verifies from its issue time. It
	// equals the gateway's holderProofLifetime.
	HolderProofLifetime = 5 * time.Minute

	holderKeyTries = 8
	nonceBytes     = 16
)

var (
	ErrNoTicketFunc    = errors.New("relay: a ticket function is required")
	ErrNoAddress       = errors.New("relay: the gateway address is required")
	ErrNoTarget        = errors.New("relay: the target peer id is required")
	ErrNoChainID       = errors.New("relay: the chain id is required (WithChainID)")
	ErrTicketNoID      = errors.New("relay: the ticket has no ticket id")
	ErrTicketNoConn    = errors.New("relay: the ticket has no connection id")
	ErrHolderKeyFailed = errors.New("relay: could not make a holder key")
)

// TicketFunc returns the root-signed resource ticket for the holder key this session
// made. The CLI passes an I1 client here. holderPubKeyHex is the 33-byte compressed
// secp256k1 public key in hex; the ticket must name it as its holder_pubkey.
type TicketFunc func(ctx context.Context, holderPubKeyHex, targetPeerID string) (signing.ResourceTicketRecord, error)

// DialFunc opens the transport connection (the default is a TCP net.Dialer).
type DialFunc func(ctx context.Context, network, address string) (net.Conn, error)

type config struct {
	chainID string
	dial    DialFunc
	now     func() time.Time
}

// Option customises Dial.
type Option func(*config)

// WithChainID sets the chain id the holder proof is signed for. It must equal the
// gateway's chain id. It is required: Dial refuses to guess.
func WithChainID(chainID string) Option { return func(c *config) { c.chainID = chainID } }

// WithDialer replaces the transport dialer (tests, proxies).
func WithDialer(d DialFunc) Option { return func(c *config) { c.dial = d } }

// WithClock replaces the clock used for the holder proof window (tests).
func WithClock(now func() time.Time) Option { return func(c *config) { c.now = now } }

// firstLine is the wire shape of the first relay line. Its fields are the gateway's
// RelayMessage / RelayResourceAuth / RelayHolderProof JSON names. There is no
// gatewayChallengeTicket member: that field was removed with the legacy verifier.
type firstLine struct {
	TargetPeerID string       `json:"targetPeerId"`
	ResourceAuth resourceAuth `json:"resourceAuth"`
}

type resourceAuth struct {
	Ticket       signing.ResourceTicketRecord `json:"ticket"`
	ConnectionID string                       `json:"connectionId"`
	HolderProof  holderProof                  `json:"holderProof"`
}

type holderProof struct {
	Nonce  string                `json:"nonce"`
	Signed signing.SignedMessage `json:"signed"`
}

// holderClaim is the payload the holder signs. Field order is the gateway's
// holderClaim, so signer and verifier derive identical bytes.
type holderClaim struct {
	TicketID     string `json:"ticket_id"`
	ConnectionID string `json:"connection_id"`
	Nonce        string `json:"nonce"`
}

// HolderProofPayload returns the canonical bytes a holder signs for a ticket,
// connection and nonce (same bytes as the gateway's HolderProofPayload).
func HolderProofPayload(ticketID, connectionID, nonce string) ([]byte, error) {
	return json.Marshal(holderClaim{TicketID: ticketID, ConnectionID: connectionID, Nonce: nonce})
}

// Dial opens a relay session to the gateway at addr for targetPeerID and returns the
// connection after the first line is written. Order: arguments, holder key, ticket
// (ticketFn), holder proof, then the network. A ticket failure therefore opens no
// connection and writes nothing. Dial never reads from the connection.
func Dial(ctx context.Context, addr, targetPeerID string, ticketFn TicketFunc, opts ...Option) (net.Conn, error) {
	cfg := config{now: time.Now}
	for _, o := range opts {
		o(&cfg)
	}
	switch {
	case ticketFn == nil:
		return nil, ErrNoTicketFunc
	case addr == "":
		return nil, ErrNoAddress
	case targetPeerID == "":
		return nil, ErrNoTarget
	case cfg.chainID == "":
		return nil, ErrNoChainID
	}
	// A cancelled or expired context must cost nothing: the ticket function is the I1
	// client, which may open a spend hold and have the root mint a ticket.
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if cfg.dial == nil {
		d := &net.Dialer{}
		cfg.dial = d.DialContext
	}

	priv, pubHex, err := newHolderKey()
	if err != nil {
		return nil, err
	}
	defer wipe(priv)

	rec, err := ticketFn(ctx, pubHex, targetPeerID)
	if err != nil {
		return nil, fmt.Errorf("relay: ticket: %w", err)
	}
	// A slow issuer may outlive the context: do not go on to dial.
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if rec.Ticket.TicketID == "" {
		return nil, ErrTicketNoID
	}
	if rec.Ticket.ConnectionID == "" {
		return nil, ErrTicketNoConn
	}

	nonce, err := newNonce()
	if err != nil {
		return nil, err
	}
	proof, err := signHolderProof(priv, cfg.chainID, rec.Ticket.TicketID, rec.Ticket.ConnectionID, nonce, cfg.now())
	if err != nil {
		return nil, fmt.Errorf("relay: holder proof: %w", err)
	}
	line, err := json.Marshal(firstLine{
		TargetPeerID: targetPeerID,
		ResourceAuth: resourceAuth{Ticket: rec, ConnectionID: rec.Ticket.ConnectionID, HolderProof: proof},
	})
	if err != nil {
		return nil, err
	}
	line = append(line, '\n')

	conn, err := cfg.dial(ctx, "tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("relay: dial %s: %w", addr, err)
	}
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetWriteDeadline(dl)
	}
	if _, err := conn.Write(line); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("relay: write first line: %w", err)
	}
	_ = conn.SetWriteDeadline(time.Time{})
	return conn, nil
}

// newHolderKey makes a fresh secp256k1 private key from 32 random bytes and returns
// it with the compressed public key in hex. The caller wipes the private key.
func newHolderKey() ([]byte, string, error) {
	for i := 0; i < holderKeyTries; i++ {
		priv := make([]byte, 32)
		if _, err := rand.Read(priv); err != nil {
			return nil, "", fmt.Errorf("%w: %v", ErrHolderKeyFailed, err)
		}
		s, err := signing.NewLocalSigner(priv)
		if err != nil {
			wipe(priv) // not a valid scalar: try again
			continue
		}
		return priv, hex.EncodeToString(s.PublicKey()), nil
	}
	return nil, "", ErrHolderKeyFailed
}

func newNonce() (string, error) {
	b := make([]byte, nonceBytes)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("relay: nonce: %w", err)
	}
	return hex.EncodeToString(b), nil
}

func signHolderProof(priv []byte, chainID, ticketID, connectionID, nonce string, now time.Time) (holderProof, error) {
	payload, err := HolderProofPayload(ticketID, connectionID, nonce)
	if err != nil {
		return holderProof{}, err
	}
	signed, err := signing.SignMessage(priv, signing.MessageEnvelope{
		SchemaVersion: signing.MessageSchemaVersion,
		Domain:        signing.ChainDomain,
		Purpose:       HolderProofPurpose,
		ChainID:       chainID,
		Nonce:         nonce,
		IssuedAtUnix:  now.Unix(),
		ExpiresAtUnix: now.Add(HolderProofLifetime).Unix(),
		Payload:       payload,
	})
	if err != nil {
		return holderProof{}, err
	}
	return holderProof{Nonce: nonce, Signed: signed}, nil
}

func wipe(b []byte) {
	for i := range b {
		b[i] = 0
	}
}
