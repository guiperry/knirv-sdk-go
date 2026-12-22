package dveevidence

import (
	"encoding/json"
	"os"
	"strings"

	knirvsigning "github.com/guiperry/knirv-sdk-go/signing"
)

// ResolveSessionResolverFromEnv builds the session-key registry from
// KNIRV_DVE_SESSION_KEYS_JSON: {"<key_id>": {"address": "knirv1...", "chain_id": "..."}}.
// An entry with an empty id or chain id, or an address the SDK refuses, is
// skipped. A registry with no valid entry returns nil, and verification then
// fails closed.
func ResolveSessionResolverFromEnv() SessionResolver {
	raw := strings.TrimSpace(os.Getenv("KNIRV_DVE_SESSION_KEYS_JSON"))
	if raw == "" {
		return nil
	}
	var registry map[string]SessionKey
	if err := json.Unmarshal([]byte(raw), &registry); err != nil {
		return nil
	}
	keys := make(map[string]SessionKey, len(registry))
	for keyID, key := range registry {
		if keyID == "" || key.ChainID == "" || key.Address == "" {
			continue
		}
		if !canonicalSessionAddress(key.Address) {
			continue
		}
		keys[keyID] = key
	}
	if len(keys) == 0 {
		return nil
	}
	return ResolverFromSessionKeys(keys)
}

// canonicalSessionAddress accepts only the lowercase bech32 form of a knirv
// address whose payload re-encodes to the same string, the same rule as the
// commit trust store.
func canonicalSessionAddress(address string) bool {
	raw, err := knirvsigning.DecodeAddress(address, knirvsigning.DefaultAddressPrefix)
	if err != nil {
		return false
	}
	canonical, err := knirvsigning.EncodeAddress(raw, knirvsigning.DefaultAddressPrefix)
	return err == nil && canonical == address
}
