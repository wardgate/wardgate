package ssh

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/wardgate/wardgate/internal/auth"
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
	handler, pool := newTestHandler()
	defer func() {
		if pool.client.execCount > 0 {
			t.Error("command must not be executed")
		}
	}()
	req := httptest.NewRequest("POST", "/exec", strings.NewReader(`{"command":"ls"}`))
	req.Header.Set("X-Agent-ID", "agent-1")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Errorf("expected 401, got %d", rec.Code)
	}
}
