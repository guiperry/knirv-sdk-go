package secrets

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

// childFakeBao is a disposable OpenBao stand-in for the child AppRole path. It
// accepts one wrap token and one role/secret pair, and records what it saw so
// tests can assert the exact calls. It never touches a real vault.
type childFakeBao struct {
	mu        sync.Mutex
	wrapToken string
	roleID    string
	secretID  string
	unwrapHit int
	loginHit  int
	unwrapErr bool
}

func (f *childFakeBao) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	switch r.URL.Path {
	case "/v1/sys/wrapping/unwrap":
		f.unwrapHit++
		if r.Method != http.MethodPost || r.Header.Get("X-Vault-Token") != f.wrapToken || f.unwrapErr {
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"errors":["permission denied"]}`))
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"secret_id": f.secretID}})
	case "/v1/auth/approle/login":
		f.loginHit++
		var body map[string]string
		if r.Method != http.MethodPut || json.NewDecoder(r.Body).Decode(&body) != nil ||
			body["role_id"] != f.roleID || body["secret_id"] != f.secretID {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"errors":["invalid role or secret"]}`))
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"auth": map[string]any{"client_token": "role-token-1"}})
	default:
		w.WriteHeader(http.StatusNotFound)
	}
}

func writeWrapFile(t *testing.T, mode os.FileMode, token string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "bao-validation-wrap.txt")
	if err := os.WriteFile(path, []byte(token+"\n"), 0o600); err != nil {
		t.Fatalf("write wrap file: %v", err)
	}
	if err := os.Chmod(path, mode); err != nil {
		t.Fatalf("chmod wrap file: %v", err)
	}
	return path
}

func newChildFake(t *testing.T) (string, *childFakeBao, func()) {
	t.Helper()
	fake := &childFakeBao{wrapToken: "wrap-abc", roleID: "role-validation", secretID: "sid-1"}
	socket, stop := fakeBao(t, fake)
	return socket, fake, stop
}

func TestChildAppRoleLoginUnwrapsAndLogsIn(t *testing.T) {
	socket, fake, stop := newChildFake(t)
	defer stop()
	wrap := writeWrapFile(t, 0o600, "wrap-abc")

	token, err := ChildAppRoleLogin(context.Background(), socket, "role-validation", wrap)
	if err != nil {
		t.Fatalf("ChildAppRoleLogin: %v", err)
	}
	if token != "role-token-1" {
		t.Fatalf("token = %q, want role-token-1", token)
	}
	if fake.unwrapHit != 1 || fake.loginHit != 1 {
		t.Fatalf("calls unwrap=%d login=%d, want 1 and 1", fake.unwrapHit, fake.loginHit)
	}
}

func TestChildAppRoleLoginRejectsLooseWrapFileMode(t *testing.T) {
	socket, fake, stop := newChildFake(t)
	defer stop()
	wrap := writeWrapFile(t, 0o644, "wrap-abc")

	if _, err := ChildAppRoleLogin(context.Background(), socket, "role-validation", wrap); err == nil {
		t.Fatal("expected error for a wrap token file readable by others")
	}
	if fake.unwrapHit != 0 {
		t.Fatalf("unwrap called %d times for a rejected file, want 0", fake.unwrapHit)
	}
}

func TestChildAppRoleLoginRejectsEmptyWrapFile(t *testing.T) {
	socket, _, stop := newChildFake(t)
	defer stop()
	wrap := writeWrapFile(t, 0o600, "   ")

	if _, err := ChildAppRoleLogin(context.Background(), socket, "role-validation", wrap); err == nil {
		t.Fatal("expected error for an empty wrap token file")
	}
}

func TestChildAppRoleLoginMissingInputs(t *testing.T) {
	ctx := context.Background()
	wrap := writeWrapFile(t, 0o600, "wrap-abc")
	cases := []struct {
		name, socket, role, file string
	}{
		{"no socket", "", "role-validation", wrap},
		{"no role id", "/nonexistent/bao.sock", "", wrap},
		{"no wrap file", "/nonexistent/bao.sock", "role-validation", ""},
	}
	for _, c := range cases {
		if _, err := ChildAppRoleLogin(ctx, c.socket, c.role, c.file); err == nil {
			t.Fatalf("%s: expected error", c.name)
		}
	}
}

func TestChildAppRoleLoginUnwrapDeniedDoesNotLeakToken(t *testing.T) {
	socket, fake, stop := newChildFake(t)
	defer stop()
	fake.unwrapErr = true
	wrap := writeWrapFile(t, 0o600, "wrap-abc")

	_, err := ChildAppRoleLogin(context.Background(), socket, "role-validation", wrap)
	if err == nil {
		t.Fatal("expected unwrap failure")
	}
	if !strings.Contains(err.Error(), "http 403") {
		t.Fatalf("error %q does not name the step and status", err)
	}
	if strings.Contains(err.Error(), "wrap-abc") || strings.Contains(err.Error(), "sid-1") {
		t.Fatalf("error leaks a credential: %q", err)
	}
	if fake.loginHit != 0 {
		t.Fatalf("login attempted after failed unwrap")
	}
}

func TestChildAppRoleLoginBadRoleFails(t *testing.T) {
	socket, _, stop := newChildFake(t)
	defer stop()
	wrap := writeWrapFile(t, 0o600, "wrap-abc")

	_, err := ChildAppRoleLogin(context.Background(), socket, "role-backend", wrap)
	if err == nil {
		t.Fatal("expected login failure for a role the secret-id does not belong to")
	}
	if !strings.Contains(err.Error(), "approle login: http 400") {
		t.Fatalf("error %q does not name the login step and status", err)
	}
}
