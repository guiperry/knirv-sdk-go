package secrets

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
)

// maxChildAuthBody bounds how much of an OpenBao auth response a child reads.
const maxChildAuthBody = 64 << 10

// ChildAppRoleLogin turns a launcher-issued, response-wrapped secret-id into a
// short-lived role token for one child process (PEND-23 / T-621, unit 1).
//
// Flow: read the 0600 wrap-token file the launcher wrote, unwrap it once (the
// unwrap yields the role's secret-id, never the admin token), then log in with
// role_id + secret_id to get a token scoped to this child's AppRole. Errors name
// the step and the HTTP status only; they never carry the wrap token, the
// secret-id or the returned client token.
func ChildAppRoleLogin(ctx context.Context, socket, roleID, wrapTokenFile string) (string, error) {
	if strings.TrimSpace(socket) == "" || strings.TrimSpace(roleID) == "" || strings.TrimSpace(wrapTokenFile) == "" {
		return "", fmt.Errorf("secrets: child AppRole login needs a socket, a role id and a wrap token file")
	}
	wrapToken, err := readChildWrapToken(wrapTokenFile)
	if err != nil {
		return "", err
	}
	secretID, err := unwrapChildSecretID(ctx, socket, wrapToken)
	if err != nil {
		return "", err
	}
	return childAppRoleLogin(ctx, socket, roleID, secretID)
}

// readChildWrapToken reads the single-use wrap token from a file that must be
// a regular file accessible only by its owner (mode 0600 or stricter).
func readChildWrapToken(path string) (string, error) {
	info, err := os.Stat(path)
	if err != nil {
		return "", fmt.Errorf("secrets: stat wrap token file: %w", err)
	}
	if !info.Mode().IsRegular() || info.Mode().Perm()&0o077 != 0 {
		return "", fmt.Errorf("secrets: wrap token file must be a regular file with mode 0600 or stricter")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return "", fmt.Errorf("secrets: read wrap token file: %w", err)
	}
	token := strings.TrimSpace(string(data))
	if token == "" {
		return "", fmt.Errorf("secrets: wrap token file is empty")
	}
	return token, nil
}

// unwrapChildSecretID calls sys/wrapping/unwrap with the wrap token as the
// bearer, and returns the secret-id carried inside the wrapped response.
func unwrapChildSecretID(ctx context.Context, socket, wrapToken string) (string, error) {
	var out struct {
		Data struct {
			SecretID string `json:"secret_id"`
		} `json:"data"`
	}
	code, err := childBaoJSON(ctx, socket, http.MethodPost, "sys/wrapping/unwrap", wrapToken, nil, &out)
	if err != nil {
		return "", fmt.Errorf("secrets: unwrap child secret-id: %w", err)
	}
	if code < 200 || code >= 300 {
		return "", fmt.Errorf("secrets: unwrap child secret-id: http %d", code)
	}
	if out.Data.SecretID == "" {
		return "", fmt.Errorf("secrets: unwrap child secret-id: empty secret id")
	}
	return out.Data.SecretID, nil
}

// childAppRoleLogin exchanges role_id + secret_id for a client token.
func childAppRoleLogin(ctx context.Context, socket, roleID, secretID string) (string, error) {
	var out struct {
		Auth struct {
			ClientToken string `json:"client_token"`
		} `json:"auth"`
	}
	body := map[string]string{"role_id": roleID, "secret_id": secretID}
	code, err := childBaoJSON(ctx, socket, http.MethodPut, "auth/approle/login", "", body, &out)
	if err != nil {
		return "", fmt.Errorf("secrets: approle login: %w", err)
	}
	if code < 200 || code >= 300 {
		return "", fmt.Errorf("secrets: approle login: http %d", code)
	}
	if out.Auth.ClientToken == "" {
		return "", fmt.Errorf("secrets: approle login: empty token")
	}
	return out.Auth.ClientToken, nil
}

// childBaoJSON performs one OpenBao API call over the node-local unix socket.
// Transport errors are reported without the underlying text, which can echo
// request details.
func childBaoJSON(ctx context.Context, socket, method, path, token string, body any, out any) (int, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	var reader io.Reader
	if body != nil {
		buf, err := json.Marshal(body)
		if err != nil {
			return 0, fmt.Errorf("encode request")
		}
		reader = bytes.NewReader(buf)
	}
	req, err := http.NewRequestWithContext(ctx, method, "http://localhost/v1/"+path, reader)
	if err != nil {
		return 0, fmt.Errorf("build request")
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		req.Header.Set("X-Vault-Token", token)
	}
	resp, err := newUnixClient(socket).Do(req)
	if err != nil {
		return 0, fmt.Errorf("transport error")
	}
	defer resp.Body.Close()
	if out != nil && resp.StatusCode >= 200 && resp.StatusCode < 300 {
		if err := json.NewDecoder(io.LimitReader(resp.Body, maxChildAuthBody)).Decode(out); err != nil {
			return resp.StatusCode, fmt.Errorf("invalid response")
		}
	}
	return resp.StatusCode, nil
}
