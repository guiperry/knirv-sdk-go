package signing

import (
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
)

// Root anchor (T-232 A1): the pinned public key of each network's root (Oracle)
// signer. A node that holds no root.key uses it to know which resource tickets are
// genuine. The gateway, the CLI and KNIRVSERVER all read it from here, so there is
// one value per network.
//
// The values come from public output only: every root-signed replication head
// carries the root's public key, and scripts/pin_root_anchor.sh verifies one head
// per network (signature, and Address(public_key) == owner_address) and PRINTS the
// two constant lines below. A human pastes them in. No agent and no script reads
// root.key for this, and the script never writes code.
//
// Until a network is pinned its constants are empty and RootAnchorPubKey returns
// ErrRootAnchorUnpinned, so callers keep the honest refusal (relay unavailable).
//
// Rotating the root key means a new SDK release with re-pinned values, a rebuild
// and a gateway upgrade, all before the old key is retired.
const (
	rootAnchorTestnetPubKeyHex = ""
	rootAnchorTestnetAddress   = ""
	rootAnchorMainnetPubKeyHex = ""
	rootAnchorMainnetAddress   = ""
)

// Root anchor networks. Network modes fold onto these (see RootAnchorNetwork).
const (
	RootAnchorTestnet = "testnet"
	RootAnchorMainnet = "mainnet"
)

var (
	// ErrRootAnchorUnpinned: the network has an anchor slot but no value yet.
	ErrRootAnchorUnpinned = errors.New("signing: no root anchor is pinned for this network yet")
	// ErrRootAnchorNetwork: the network mode has no anchor slot at all (development,
	// enterprise, or an unknown mode). Such a node needs its root's own key.
	ErrRootAnchorNetwork = errors.New("signing: this network mode has no pinned root anchor")
	// ErrRootAnchorInvalid: a pinned value is malformed, half pinned, or its key does
	// not hash to its address. It is never used.
	ErrRootAnchorInvalid = errors.New("signing: pinned root anchor is invalid")
	// ErrRootPubKeyHex: a root public key in hex form is not 66 lower-case hex
	// characters encoding a valid compressed secp256k1 key.
	ErrRootPubKeyHex = errors.New("signing: root public key must be 66 lower-case hex characters of a compressed secp256k1 key")
)

type rootAnchorPin struct{ pubKeyHex, address string }

// rootAnchorPins maps each anchor network to its pinned values. It is a variable
// only so the package tests can exercise pinned networks with synthetic keys.
var rootAnchorPins = map[string]rootAnchorPin{
	RootAnchorTestnet: {rootAnchorTestnetPubKeyHex, rootAnchorTestnetAddress},
	RootAnchorMainnet: {rootAnchorMainnetPubKeyHex, rootAnchorMainnetAddress},
}

// RootAnchorNetwork folds a node network mode onto an anchor network:
// "production", "prod" and "mainnet" -> mainnet; "testnet" -> testnet (case and
// surrounding space ignored). Any other mode returns ErrRootAnchorNetwork.
func RootAnchorNetwork(mode string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case "production", "prod", "mainnet":
		return RootAnchorMainnet, nil
	case "testnet":
		return RootAnchorTestnet, nil
	}
	return "", fmt.Errorf("%w: %q", ErrRootAnchorNetwork, mode)
}

// RootAnchorPubKey returns the pinned 33-byte compressed root public key for the
// network mode. Every call re-checks the pin (hex form, curve point, and that the
// key's SDK address equals the pinned address) and returns a fresh slice.
func RootAnchorPubKey(mode string) ([]byte, error) {
	pin, err := rootAnchorPinFor(mode)
	if err != nil {
		return nil, err
	}
	return checkRootAnchor(pin)
}

// RootAnchorAddress returns the pinned root address for the network mode, after
// the same checks as RootAnchorPubKey.
func RootAnchorAddress(mode string) (string, error) {
	pin, err := rootAnchorPinFor(mode)
	if err != nil {
		return "", err
	}
	if _, err := checkRootAnchor(pin); err != nil {
		return "", err
	}
	return pin.address, nil
}

func rootAnchorPinFor(mode string) (rootAnchorPin, error) {
	network, err := RootAnchorNetwork(mode)
	if err != nil {
		return rootAnchorPin{}, err
	}
	pin, ok := rootAnchorPins[network]
	if !ok {
		return rootAnchorPin{}, fmt.Errorf("%w: %s", ErrRootAnchorNetwork, network)
	}
	return pin, nil
}

func checkRootAnchor(pin rootAnchorPin) ([]byte, error) {
	if pin.pubKeyHex == "" && pin.address == "" {
		return nil, ErrRootAnchorUnpinned
	}
	if pin.pubKeyHex == "" || pin.address == "" {
		return nil, fmt.Errorf("%w: half pinned (key and address go together)", ErrRootAnchorInvalid)
	}
	pub, err := ParseRootPubKeyHex(pin.pubKeyHex)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrRootAnchorInvalid, err)
	}
	addr, err := Address(pub, DefaultAddressPrefix)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrRootAnchorInvalid, err)
	}
	if addr != pin.address {
		return nil, fmt.Errorf("%w: key does not hash to the pinned address", ErrRootAnchorInvalid)
	}
	return pub, nil
}

// ParseRootPubKeyHex strictly parses a root public key given as hex (the pinned
// constant, or KNIRV_ORACLE_ROOT_PUBKEY): exactly 66 lower-case hex characters, a
// 0x02/0x03 prefix, and a point on the curve (checked by the SDK core). A 64-hex
// value (private-key sized) is refused like any other malformed value, and the
// error never echoes the input.
func ParseRootPubKeyHex(s string) ([]byte, error) {
	if len(s) != 66 || s != strings.ToLower(s) {
		return nil, ErrRootPubKeyHex
	}
	pub, err := hex.DecodeString(s)
	if err != nil {
		return nil, ErrRootPubKeyHex
	}
	if pub[0] != 0x02 && pub[0] != 0x03 {
		return nil, ErrRootPubKeyHex
	}
	// The core refuses a point that is not on the curve.
	if _, err := Address(pub, DefaultAddressPrefix); err != nil {
		return nil, ErrRootPubKeyHex
	}
	return pub, nil
}
