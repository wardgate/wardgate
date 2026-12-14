package approval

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

func newGuardedHandler(t *testing.T, proxies ...string) (*AdminHandler, *time.Time) {
	t.Helper()
	g, err := authguard.New(proxies)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	g.SetClock(func() time.Time { return now })
	h := newScopedHandler(NewManager("http://localhost:8080", 5*time.Second), testAdminKey)
	h.SetGuard(g)
	return h, &now
}

func doRequestFrom(h http.Handler, remote, xff, method, path, key string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, path, nil)
	req.RemoteAddr = remote
	if xff != "" {
		req.Header.Set("X-Forwarded-For", xff)
	}
	if key != "" {
		req.Header.Set("Authorization", "Bearer "+key)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func TestAdminHandler_WrongKeysAreLimited(t *testing.T) {
	var buf bytes.Buffer
	prev := log.Writer()
	log.SetOutput(&buf)
	defer log.SetOutput(prev)

	h, now := newGuardedHandler(t)
	const attacker, other = "203.0.113.5:4000", "203.0.113.6:4000"
	wrongKeys := []string{"wrong-key-1", "wrong-key-2", "wrong-key-3", "wrong-key-4", "wrong-key-5"}

	for i, key := range wrongKeys {
		rec := doRequestFrom(h, attacker, "", http.MethodGet, "/ui/api/approvals", key)
		if rec.Code != http.StatusUnauthorized || strings.TrimSpace(rec.Body.String()) != "unauthorized" {
			t.Fatalf("attempt %d: expected 401 unauthorized, got %d %q", i+1, rec.Code, rec.Body.String())
		}
	}
	if n := strings.Count(buf.String(), "auth: refused admin key from 203.0.113.5"); n != 5 {
		t.Errorf("want one log line per refused attempt, got %d:\n%s", n, buf.String())
	}

	rec := doRequestFrom(h, attacker, "", http.MethodGet, "/ui/api/approvals", "wrong-key-6")
	if rec.Code != http.StatusTooManyRequests || rec.Header().Get("Retry-After") == "" {
		t.Fatalf("sixth attempt: expected 429 with Retry-After, got %d", rec.Code)
	}
	// While blocked the key is not looked at, not even the right one.
	if rec := doRequestFrom(h, attacker, "", http.MethodGet, "/ui/api/approvals", testAdminKey); rec.Code != http.StatusTooManyRequests {
		t.Errorf("correct key while blocked: expected 429, got %d", rec.Code)
	}
	if rec := doRequestFrom(h, other, "", http.MethodGet, "/ui/api/approvals", testAdminKey); rec.Code != http.StatusOK {
		t.Errorf("another source: expected 200, got %d", rec.Code)
	}

	for _, secret := range append(wrongKeys, "wrong-key-6", testAdminKey, testReadKey, testDecideKey) {
		if strings.Contains(buf.String(), secret) {
			t.Errorf("log contains a presented or configured key")
		}
	}

	// After the block the right key works again and clears the counter.
	*now = now.Add(2 * time.Second)
	if rec := doRequestFrom(h, attacker, "", http.MethodGet, "/ui/api/approvals", testAdminKey); rec.Code != http.StatusOK {
		t.Errorf("correct key after the block: expected 200, got %d", rec.Code)
	}
}

func TestAdminHandler_MissingHeaderCountsAsFailure(t *testing.T) {
	h, _ := newGuardedHandler(t)
	for i := 0; i < 5; i++ {
		if rec := doRequestFrom(h, "203.0.113.5:1", "", http.MethodGet, "/ui/api/approvals", ""); rec.Code != http.StatusUnauthorized {
			t.Fatalf("expected 401, got %d", rec.Code)
		}
	}
	if rec := doRequestFrom(h, "203.0.113.5:1", "", http.MethodGet, "/ui/api/approvals", ""); rec.Code != http.StatusTooManyRequests {
		t.Errorf("expected 429, got %d", rec.Code)
	}
}

// A poller with a valid key, and refusals that are not about the key (scope,
// unknown route), never count toward the limit.
func TestAdminHandler_SuccessAndScopeRefusalsDoNotCount(t *testing.T) {
	h, _ := newGuardedHandler(t)
	for i := 0; i < 50; i++ {
		if rec := doRequestFrom(h, "203.0.113.5:1", "", http.MethodGet, "/ui/api/approvals", testReadKey); rec.Code != http.StatusOK {
			t.Fatalf("poll %d: expected 200, got %d", i, rec.Code)
		}
		if rec := doRequestFrom(h, "203.0.113.5:1", "", http.MethodGet, "/ui/api/logs", testReadKey); rec.Code != http.StatusForbidden {
			t.Fatalf("scope refusal %d: expected 403, got %d", i, rec.Code)
		}
		if rec := doRequestFrom(h, "203.0.113.5:1", "", http.MethodGet, "/ui/api/nope", testAdminKey); rec.Code != http.StatusNotFound {
			t.Fatalf("unknown route %d: expected 404, got %d", i, rec.Code)
		}
	}
}

func TestAdminHandler_TrustedProxy(t *testing.T) {
	// From a trusted proxy the forwarded address is counted, so one client
	// cannot lock out the others behind the same proxy.
	h, _ := newGuardedHandler(t, "10.0.0.0/8")
	for i := 0; i < 6; i++ {
		doRequestFrom(h, "10.0.0.2:1", "198.51.100.1", http.MethodGet, "/ui/api/approvals", "wrong")
	}
	if rec := doRequestFrom(h, "10.0.0.2:1", "198.51.100.1", http.MethodGet, "/ui/api/approvals", testAdminKey); rec.Code != http.StatusTooManyRequests {
		t.Errorf("blocked client behind the proxy: expected 429, got %d", rec.Code)
	}
	if rec := doRequestFrom(h, "10.0.0.2:1", "198.51.100.2", http.MethodGet, "/ui/api/approvals", testAdminKey); rec.Code != http.StatusOK {
		t.Errorf("other client behind the proxy: expected 200, got %d", rec.Code)
	}

	// From an untrusted address the header is ignored: changing it does not
	// give a fresh counter.
	h, _ = newGuardedHandler(t, "10.0.0.0/8")
	for i := 0; i < 6; i++ {
		doRequestFrom(h, "203.0.113.5:1", "198.51.100."+string(rune('1'+i)), http.MethodGet, "/ui/api/approvals", "wrong")
	}
	if rec := doRequestFrom(h, "203.0.113.5:1", "198.51.100.99", http.MethodGet, "/ui/api/approvals", testAdminKey); rec.Code != http.StatusTooManyRequests {
		t.Errorf("untrusted source with a forged header: expected 429, got %d", rec.Code)
	}
}
