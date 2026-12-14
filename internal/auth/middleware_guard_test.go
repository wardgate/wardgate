package auth

import (
	"bytes"
	"log"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/wardgate/wardgate/internal/authguard"
	"github.com/wardgate/wardgate/internal/config"
)

func agentRequest(m http.Handler, remote, key string) *httptest.ResponseRecorder {
	req := httptest.NewRequest("GET", "/tasks", nil)
	req.RemoteAddr = remote
	if key != "" {
		req.Header.Set("Authorization", "Bearer "+key)
	}
	rec := httptest.NewRecorder()
	m.ServeHTTP(rec, req)
	return rec
}

func TestAgentAuth_WrongKeysAreLimited(t *testing.T) {
	var buf bytes.Buffer
	prev := log.Writer()
	log.SetOutput(&buf)
	defer log.SetOutput(prev)

	t.Setenv("TEST_GUARD_AGENT_KEY", "guard-test-agent-key")
	g, err := authguard.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	g.SetClock(func() time.Time { return now })

	m := NewAgentAuthMiddleware([]config.AgentConfig{{ID: "a", KeyEnv: "TEST_GUARD_AGENT_KEY"}}, nil,
		http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusOK) }))
	m.SetGuard(g)

	for i := 0; i < 5; i++ {
		rec := agentRequest(m, "203.0.113.5:1", "wrong-agent-key")
		if rec.Code != http.StatusUnauthorized || strings.TrimSpace(rec.Body.String()) != "invalid agent key" {
			t.Fatalf("attempt %d: expected 401 invalid agent key, got %d %q", i+1, rec.Code, rec.Body.String())
		}
	}
	if n := strings.Count(buf.String(), "auth: refused agent key from 203.0.113.5"); n != 5 {
		t.Errorf("want one log line per refused attempt, got %d", n)
	}
	if strings.Contains(buf.String(), "wrong-agent-key") || strings.Contains(buf.String(), "guard-test-agent-key") {
		t.Error("log contains a key")
	}

	rec := agentRequest(m, "203.0.113.5:1", "wrong-agent-key")
	if rec.Code != http.StatusTooManyRequests || rec.Header().Get("Retry-After") == "" {
		t.Fatalf("sixth attempt: expected 429 with Retry-After, got %d", rec.Code)
	}
	if rec := agentRequest(m, "203.0.113.5:1", "guard-test-agent-key"); rec.Code != http.StatusTooManyRequests {
		t.Errorf("correct key while blocked: expected 429, got %d", rec.Code)
	}
	if rec := agentRequest(m, "203.0.113.6:1", "guard-test-agent-key"); rec.Code != http.StatusOK {
		t.Errorf("another source: expected 200, got %d", rec.Code)
	}

	// A missing header is the cheapest probe and counts too.
	for i := 0; i < 5; i++ {
		agentRequest(m, "203.0.113.7:1", "")
	}
	if rec := agentRequest(m, "203.0.113.7:1", ""); rec.Code != http.StatusTooManyRequests {
		t.Errorf("missing header: expected 429 after five, got %d", rec.Code)
	}

	// Correct keys never count, however many.
	for i := 0; i < 50; i++ {
		if rec := agentRequest(m, "203.0.113.8:1", "guard-test-agent-key"); rec.Code != http.StatusOK {
			t.Fatalf("request %d with the correct key: got %d", i, rec.Code)
		}
	}
}

// Keys are compared one by one against every configured key, so behaviour
// must not depend on a map: each key maps to its own agent, others are refused.
func TestAgentAuth_ComparesAgainstEveryKey(t *testing.T) {
	t.Setenv("TEST_CMP_KEY_ONE", "compare-key-one")
	t.Setenv("TEST_CMP_KEY_TWO", "compare-key-two")
	var got string
	m := NewAgentAuthMiddleware([]config.AgentConfig{
		{ID: "one", KeyEnv: "TEST_CMP_KEY_ONE"},
		{ID: "two", KeyEnv: "TEST_CMP_KEY_TWO"},
	}, nil, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = AgentIDFromContext(r.Context())
	}))

	for key, want := range map[string]string{"compare-key-one": "one", "compare-key-two": "two"} {
		got = ""
		if rec := agentRequest(m, "203.0.113.5:1", key); rec.Code != http.StatusOK || got != want {
			t.Errorf("key of agent %q: status %d, identity %q", want, rec.Code, got)
		}
	}
	for _, key := range []string{"compare-key-on", "compare-key-one ", "compare-key-three", "x"} {
		if rec := agentRequest(m, "203.0.113.5:1", key); rec.Code != http.StatusUnauthorized {
			t.Errorf("key %q: expected 401, got %d", key, rec.Code)
		}
	}
}

// Startup refuses two agents with the same key. Should that check ever be
// bypassed, the middleware must refuse the key instead of picking an agent.
func TestAgentAuth_AmbiguousKeyRefused(t *testing.T) {
	t.Setenv("TEST_DUP_KEY_ONE", "duplicate-agent-key")
	t.Setenv("TEST_DUP_KEY_TWO", "duplicate-agent-key")
	m := NewAgentAuthMiddleware([]config.AgentConfig{
		{ID: "one", KeyEnv: "TEST_DUP_KEY_ONE"},
		{ID: "two", KeyEnv: "TEST_DUP_KEY_TWO"},
	}, nil, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("an ambiguous key must not reach the handler")
	}))
	if rec := agentRequest(m, "203.0.113.5:1", "duplicate-agent-key"); rec.Code != http.StatusUnauthorized {
		t.Errorf("expected 401, got %d", rec.Code)
	}
}

func TestKeyMatches(t *testing.T) {
	for _, tc := range []struct {
		presented, configured string
		want                  bool
	}{
		{"abc", "abc", true},
		{"abc", "abd", false},
		{"abc", "abcd", false},
		{"", "", false},
		{"abc", "", false},
	} {
		if got := KeyMatches(tc.presented, tc.configured); got != tc.want {
			t.Errorf("KeyMatches(%q, %q) = %v", tc.presented, tc.configured, got)
		}
	}
}
