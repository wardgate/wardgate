package hub

import (
	"bytes"
	"log"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/wardgate/wardgate/internal/authguard"
)

func conclaveRequest(key, name, remote string) *http.Request {
	req := httptest.NewRequest("GET", "/conclaves/ws", nil)
	req.RemoteAddr = remote
	if key != "" {
		req.Header.Set("Authorization", "Bearer "+key)
	}
	req.Header.Set("X-Conclave-Name", name)
	return req
}

func newAuthTestHub(t *testing.T) *Hub {
	t.Helper()
	t.Setenv("TEST_HUB_AUTH_KEY_A", "hub-auth-key-a")
	t.Setenv("TEST_HUB_AUTH_KEY_B", "hub-auth-key-b")
	return NewHub("test", map[string]ConclaveConfig{
		"a": {Name: "a", KeyEnv: "TEST_HUB_AUTH_KEY_A"},
		"b": {Name: "b", KeyEnv: "TEST_HUB_AUTH_KEY_B"},
	})
}

func TestHubAuthenticate(t *testing.T) {
	h := newAuthTestHub(t)

	if name, err := h.authenticate(conclaveRequest("hub-auth-key-a", "a", "203.0.113.5:1")); err != nil || name != "a" {
		t.Errorf("valid key: name %q, err %v", name, err)
	}
	if name, err := h.authenticate(conclaveRequest("hub-auth-key-b", "b", "203.0.113.5:1")); err != nil || name != "b" {
		t.Errorf("valid key: name %q, err %v", name, err)
	}
	if _, err := h.authenticate(conclaveRequest("wrong", "a", "203.0.113.5:1")); err == nil || err.Error() != "invalid conclave key" {
		t.Errorf("wrong key: err %v", err)
	}
	if _, err := h.authenticate(conclaveRequest("hub-auth-key-a", "b", "203.0.113.5:1")); err == nil || !strings.Contains(err.Error(), "name mismatch") {
		t.Errorf("key of another conclave: err %v", err)
	}
	if _, err := h.authenticate(conclaveRequest("", "a", "203.0.113.5:1")); err == nil {
		t.Error("missing header must be refused")
	}
}

func TestHubAuthenticate_AmbiguousKeyRefused(t *testing.T) {
	t.Setenv("TEST_HUB_DUP_A", "hub-duplicate-key")
	t.Setenv("TEST_HUB_DUP_B", "hub-duplicate-key")
	h := NewHub("test", map[string]ConclaveConfig{
		"a": {Name: "a", KeyEnv: "TEST_HUB_DUP_A"},
		"b": {Name: "b", KeyEnv: "TEST_HUB_DUP_B"},
	})
	for _, name := range []string{"a", "b"} {
		if _, err := h.authenticate(conclaveRequest("hub-duplicate-key", name, "203.0.113.5:1")); err == nil {
			t.Errorf("a key shared by two conclaves must be refused (claimed %q)", name)
		}
	}
}

func TestHub_WrongKeysAreLimited(t *testing.T) {
	var buf bytes.Buffer
	prev := log.Writer()
	log.SetOutput(&buf)
	defer log.SetOutput(prev)

	h := newAuthTestHub(t)
	g, err := authguard.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	g.SetClock(func() time.Time { return now })
	h.SetGuard(g)

	for i := 0; i < 5; i++ {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, conclaveRequest("wrong-conclave-key", "a", "203.0.113.5:1"))
		if rec.Code != http.StatusUnauthorized || strings.TrimSpace(rec.Body.String()) != "invalid conclave key" {
			t.Fatalf("attempt %d: expected 401 invalid conclave key, got %d %q", i+1, rec.Code, rec.Body.String())
		}
	}
	if n := strings.Count(buf.String(), "auth: refused conclave key from 203.0.113.5"); n != 5 {
		t.Errorf("want one log line per refused attempt, got %d", n)
	}
	if strings.Contains(buf.String(), "wrong-conclave-key") || strings.Contains(buf.String(), "hub-auth-key") {
		t.Error("log contains a key")
	}

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, conclaveRequest("hub-auth-key-a", "a", "203.0.113.5:1"))
	if rec.Code != http.StatusTooManyRequests || rec.Header().Get("Retry-After") == "" {
		t.Errorf("while blocked: expected 429 with Retry-After, got %d", rec.Code)
	}
}
