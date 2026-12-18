package cortexbundle

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"strings"
)

// EncodeManifest returns the canonical signed payload: json.Marshal of the
// manifest in struct field order.
func EncodeManifest(m Manifest) ([]byte, error) {
	return json.Marshal(m)
}

// ManifestDigest returns the lowercase hex sha256 of the canonical manifest.
func ManifestDigest(m Manifest) (string, error) {
	raw, err := EncodeManifest(m)
	if err != nil {
		return "", errf(CodeManifest, "encode manifest: %v", err)
	}
	return hashHex(raw)
}

// Encode returns the canonical bundle file bytes: the canonical JSON plus one
// final newline.
func Encode(b *Bundle) ([]byte, error) {
	if b == nil {
		return nil, errf(CodeManifest, "nil bundle")
	}
	raw, err := json.Marshal(b)
	if err != nil {
		return nil, errf(CodeManifest, "encode bundle: %v", err)
	}
	return append(raw, '\n'), nil
}

// Decode parses fileBytes strictly (no unknown fields, no trailing data) and
// requires the file to be byte-canonical: exactly Encode of the parsed bundle.
func Decode(fileBytes []byte) (*Bundle, error) {
	dec := json.NewDecoder(bytes.NewReader(fileBytes))
	dec.DisallowUnknownFields()
	var b Bundle
	if err := dec.Decode(&b); err != nil {
		return nil, errf(CodeParse, "decode bundle: %v", err)
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		return nil, errf(CodeParse, "trailing data after the bundle")
	}
	canonical, err := Encode(&b)
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(canonical, fileBytes) {
		return nil, errf(CodeCanonical, "file is not the canonical encoding of its content")
	}
	return &b, nil
}

// strictBase64 decodes a required base64 field and requires its canonical
// encoding, so alternate padding bits cannot hide a second spelling.
func strictBase64(field, value string) ([]byte, error) {
	if value == "" {
		return nil, errf(CodeBase64, "%s is required", field)
	}
	raw, err := base64.StdEncoding.Strict().DecodeString(value)
	if err != nil {
		return nil, errf(CodeBase64, "%s is not canonical base64: %v", field, err)
	}
	if base64.StdEncoding.EncodeToString(raw) != value {
		return nil, errf(CodeBase64, "%s is not canonical base64", field)
	}
	return raw, nil
}

func base64Std(data []byte) string {
	return base64.StdEncoding.EncodeToString(data)
}

// lowerHex decodes a required lowercase hex field and requires its canonical
// spelling.
func lowerHex(field, value string) ([]byte, error) {
	if value == "" {
		return nil, errf(CodeHex, "%s is required", field)
	}
	if value != strings.ToLower(value) {
		return nil, errf(CodeHex, "%s must be lowercase hex", field)
	}
	raw, err := hex.DecodeString(value)
	if err != nil {
		return nil, errf(CodeHex, "%s is not hex: %v", field, err)
	}
	if hex.EncodeToString(raw) != value {
		return nil, errf(CodeHex, "%s is not canonical hex", field)
	}
	return raw, nil
}

// validID requires a non-empty printable identifier within MaxIDLen.
func validID(field, value string) error {
	if value == "" {
		return errf(CodeManifest, "%s is required", field)
	}
	if len(value) > MaxIDLen {
		return errf(CodeLimit, "%s is %d bytes, limit %d", field, len(value), MaxIDLen)
	}
	for i := 0; i < len(value); i++ {
		if value[i] < 0x21 || value[i] > 0x7e {
			return errf(CodeManifest, "%s has a non-printable byte", field)
		}
	}
	return nil
}
