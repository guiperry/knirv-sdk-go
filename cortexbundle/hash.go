package cortexbundle

import (
	"context"
	"encoding/base64"
	"encoding/json"

	knirv "github.com/guiperry/knirv-sdk-go"
)

// The Rust core is the only implementation of the cryptographic primitives;
// this binding only marshals the request and the reply.
var native = knirv.NewClient()

// hashHex returns the lowercase hex SHA-256 of data, computed by the SDK core
// (evidence.sha256 takes the bytes base64-encoded, so binary data is safe).
func hashHex(data []byte) (string, error) {
	var request struct {
		DataBase64 string `json:"data_base64"`
	}
	request.DataBase64 = base64.StdEncoding.EncodeToString(data)
	body, err := json.Marshal(request)
	if err != nil {
		return "", errf(CodeCore, "encode hash request: %v", err)
	}
	raw, err := native.Execute(context.Background(), "evidence.sha256", body)
	if err != nil {
		return "", errf(CodeCore, "core hash: %v", err)
	}
	var reply struct {
		Hex string `json:"hex"`
	}
	if err := json.Unmarshal(raw, &reply); err != nil || len(reply.Hex) != contentHashHexLen {
		return "", errf(CodeCore, "core hash returned no digest")
	}
	return reply.Hex, nil
}
