package proxy

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/wardgate/wardgate/internal/auth"
	"github.com/wardgate/wardgate/internal/config"
	"github.com/wardgate/wardgate/internal/policy"
)

// asAgent marks a test request as authenticated, the way the agent auth
// middleware does. The id is taken from the X-Agent-ID header the test set,
// or "agent-1" when the test did not set one.
func asAgent(r *http.Request) *http.Request {
	id := r.Header.Get("X-Agent-ID")
	if id == "" {
		id = "agent-1"
	}
	return r.WithContext(auth.WithAgentID(r.Context(), id))
}

// A handler reached without an authenticated identity must refuse. A header
// alone is not an identity: only the auth middleware establishes one.
func TestHandler_RefusesUnauthenticated(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("upstream must not be reached")
	}))
	defer upstream.Close()
	handler := New(config.Endpoint{Upstream: upstream.URL, Auth: config.AuthConfig{Type: "bearer", CredentialEnv: "TEST_CRED"}},
		&mockVault{creds: map[string]string{"TEST_CRED": "x"}},
		policy.New([]config.Rule{{Match: config.Match{Method: "*"}, Action: "allow"}}))
	req := httptest.NewRequest("GET", "/tasks", nil)
	req.Header.Set("X-Agent-ID", "agent-1")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Errorf("expected 401, got %d", rec.Code)
	}
}
