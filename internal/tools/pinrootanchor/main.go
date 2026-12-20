// Command pinrootanchor is the verify-and-print half of
// KNIRVSDK/scripts/pin_root_anchor.sh (T-232 A1). It reads ONE root-signed
// replication head (the JSON body of GET /oracle/v3/replication/head) on stdin,
// verifies it through the SDK core (envelope signature, head domain and chain,
// signer address == owner_address), checks that the SDK address of the head's
// public key equals owner_address, and prints the two constant lines for
// signing/rootanchor.go. It writes no file; a human pastes the lines.
//
// It reads public data only. It never reads root.key, any key file or any env
// secret, and it holds no private key.
//
// Usage: pinrootanchor -network testnet|mainnet -network-id <head network_id> < head.json
package main

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/guiperry/knirv-sdk-go/replication"
	"github.com/guiperry/knirv-sdk-go/signing"
)

const maxHeadBytes = 1 << 20

var errPin = errors.New("pinrootanchor")

func main() {
	network := flag.String("network", "", "anchor network: testnet or mainnet")
	networkID := flag.String("network-id", "", "expected head network_id for that network")
	flag.Parse()
	raw, err := io.ReadAll(io.LimitReader(os.Stdin, maxHeadBytes+1))
	if err != nil {
		fmt.Fprintf(os.Stderr, "pinrootanchor: read stdin: %v\n", err)
		os.Exit(1)
	}
	out, err := pinLines(raw, *network, *networkID, time.Now())
	if err != nil {
		fmt.Fprintf(os.Stderr, "%v\n", err)
		os.Exit(1)
	}
	fmt.Print(out)
}

// pinLines verifies one signed head and returns the constant lines to paste.
// Nothing is returned unless every check passes.
func pinLines(raw []byte, network, networkID string, now time.Time) (string, error) {
	if len(raw) > maxHeadBytes {
		return "", fmt.Errorf("%w: head body over %d bytes", errPin, maxHeadBytes)
	}
	var constName string
	switch network {
	case signing.RootAnchorTestnet:
		constName = "Testnet"
	case signing.RootAnchorMainnet:
		constName = "Mainnet"
	default:
		return "", fmt.Errorf("%w: -network must be %q or %q", errPin, signing.RootAnchorTestnet, signing.RootAnchorMainnet)
	}
	if networkID == "" {
		return "", fmt.Errorf("%w: -network-id is required", errPin)
	}
	var sh replication.SignedHead
	if err := json.Unmarshal(raw, &sh); err != nil {
		return "", fmt.Errorf("%w: decode head: %v", errPin, err)
	}
	pubHex := hex.EncodeToString(sh.Signed.PublicKey)
	pub, err := signing.ParseRootPubKeyHex(pubHex)
	if err != nil {
		return "", fmt.Errorf("%w: head public_key: %v", errPin, err)
	}
	addr, err := signing.Address(pub, signing.DefaultAddressPrefix)
	if err != nil {
		return "", fmt.Errorf("%w: address of head public_key: %v", errPin, err)
	}
	// The trust anchor is the address derived from the key itself, so the core
	// refuses any head whose owner is not this key.
	head, err := replication.VerifyHead(sh, addr, now)
	if err != nil {
		return "", fmt.Errorf("%w: head does not verify: %v", errPin, err)
	}
	if head.OwnerAddress != addr {
		return "", fmt.Errorf("%w: owner_address %q is not the address of public_key %q", errPin, head.OwnerAddress, addr)
	}
	if head.NetworkID != networkID {
		return "", fmt.Errorf("%w: head network_id %q, want %q", errPin, head.NetworkID, networkID)
	}
	return fmt.Sprintf("// %s root anchor: network_id=%s oracle_chain_id=%s head epoch=%d seq=%d, verified %s\n"+
		"rootAnchor%sPubKeyHex = %q\n"+
		"rootAnchor%sAddress   = %q\n",
		network, head.NetworkID, head.OracleChainID, head.Epoch, head.Seq, now.UTC().Format(time.RFC3339),
		constName, pubHex, constName, addr), nil
}
