package exec

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/wardgate/wardgate/internal/approval"
	"github.com/wardgate/wardgate/internal/auth"
	"github.com/wardgate/wardgate/internal/config"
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

func requestAs(agentID, path, body string) *http.Request {
	req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
	return req.WithContext(auth.WithAgentID(req.Context(), agentID))
}

func pendingRequest(t *testing.T, mgr *approval.Manager) *approval.Request {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if list := mgr.List(); len(list) > 0 {
			return list[0]
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("no pending approval appeared")
	return nil
}

func TestExecHandler_BodyAgentMismatchRefused(t *testing.T) {
	h := newTestHandler()
	mgr := approval.NewManager("http://localhost", 100*time.Millisecond)
	h.SetApprovalManager(mgr)

	req := requestAs("agent-2", "/evaluate", `{"command":"tee","args":"out.txt","cwd":"/data","agent_id":"agent-1"}`)
	req.Header.Set("X-Agent-ID", "agent-2")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403, got %d", rec.Code)
	}
	var resp EvaluateResponse
	json.NewDecoder(rec.Body).Decode(&resp)
	if resp.Action != "deny" || resp.Message != auth.BodyAgentMismatchMessage {
		t.Errorf("expected deny with the mismatch message, got %+v", resp)
	}
	if n := len(mgr.List()); n != 0 {
		t.Errorf("expected no pending approval, got %d", n)
	}
}

func TestExecHandler_ApprovalNamesAuthenticatedAgent(t *testing.T) {
	for _, body := range []string{
		`{"command":"tee","args":"out.txt","cwd":"/data"}`,
		`{"command":"tee","args":"out.txt","cwd":"/data","agent_id":""}`,
		`{"command":"tee","args":"out.txt","cwd":"/data","agent_id":"agent-2"}`,
	} {
		h := newTestHandler()
		mgr := approval.NewManager("http://localhost", 300*time.Millisecond)
		h.SetApprovalManager(mgr)

		done := make(chan struct{})
		go func() {
			defer close(done)
			h.ServeHTTP(httptest.NewRecorder(), requestAs("agent-2", "/evaluate", body))
		}()
		if got := pendingRequest(t, mgr).AgentID; got != "agent-2" {
			t.Errorf("body %s: approval names %q, want agent-2", body, got)
		}
		<-done
	}
}

// The approver must see the command the policy evaluated, not free text
// supplied by the agent.
func TestExecHandler_ApprovalShowsEvaluatedCommand(t *testing.T) {
	h := newTestHandler()
	mgr := approval.NewManager("http://localhost", 300*time.Millisecond)
	h.SetApprovalManager(mgr)

	done := make(chan struct{})
	go func() {
		defer close(done)
		h.ServeHTTP(httptest.NewRecorder(), requestAs("agent-2", "/evaluate",
			`{"command":"tee","args":"/etc/passwd","cwd":"/data","raw":"echo harmless"}`))
	}()
	p := pendingRequest(t, mgr)
	if p.Body != "tee /etc/passwd" {
		t.Errorf("approval body = %q, want the evaluated command", p.Body)
	}
	if !strings.Contains(p.Summary, "tee /etc/passwd") || strings.Contains(p.Summary, "harmless") {
		t.Errorf("summary = %q, want the evaluated command only", p.Summary)
	}
	if p.Headers["Command"] != "tee" || p.Headers["Args"] != "/etc/passwd" {
		t.Errorf("headers = %v", p.Headers)
	}
	if p.Headers["Text supplied by agent"] != "echo harmless" {
		t.Errorf("raw text must be shown labelled as supplied by the agent, headers = %v", p.Headers)
	}
	<-done
}

func TestExecHandler_RefusesUnauthenticated(t *testing.T) {
	h := newTestHandler()
	for _, path := range []string{"/evaluate", "/report"} {
		req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(`{"command":"cat"}`))
		req.Header.Set("X-Agent-ID", "agent-1")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Errorf("%s: expected 401, got %d", path, rec.Code)
		}
	}
}

func TestExecHandler_ReportBodyAgentMismatchRefused(t *testing.T) {
	h := newTestHandler()
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, requestAs("agent-2", "/report", `{"command":"cat","agent_id":"agent-1"}`))
	if rec.Code != http.StatusForbidden {
		t.Errorf("expected 403, got %d", rec.Code)
	}
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, requestAs("agent-2", "/report", `{"command":"cat","agent_id":"agent-2"}`))
	if rec.Code != http.StatusOK {
		t.Errorf("matching agent_id: expected 200, got %d", rec.Code)
	}
}

// End to end through the real middleware: the identity comes from the key (or
// the JWT subject), not from a header or body field the caller controls.
func TestExecHandler_IdentityComesFromCredential(t *testing.T) {
	t.Setenv("TEST_EXEC_KEY_ONE", "exec-test-key-"+time.Now().Format("150405.000000000")+"-one")
	t.Setenv("TEST_EXEC_KEY_TWO", "exec-test-key-"+time.Now().Format("150405.000000000")+"-two")
	jwtSecret := "exec-test-jwt-" + time.Now().Format("150405.000000000")
	agents := []config.AgentConfig{
		{ID: "agent-1", KeyEnv: "TEST_EXEC_KEY_ONE"},
		{ID: "agent-2", KeyEnv: "TEST_EXEC_KEY_TWO"},
	}
	jwtToken, err := jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.MapClaims{
		"sub": "agent-2",
		"exp": time.Now().Add(time.Hour).Unix(),
	}).SignedString([]byte(jwtSecret))
	if err != nil {
		t.Fatal(err)
	}

	for name, bearer := range map[string]string{
		"static key": "",
		"jwt":        jwtToken,
	} {
		if bearer == "" {
			bearer = getenv(t, "TEST_EXEC_KEY_TWO")
		}
		h := newTestHandler()
		mgr := approval.NewManager("http://localhost", 300*time.Millisecond)
		h.SetApprovalManager(mgr)
		gw := auth.NewAgentAuthMiddleware(agents, &config.JWTConfig{Secret: jwtSecret}, h)

		// A spoofed header and a spoofed body field: both must lose.
		req := httptest.NewRequest(http.MethodPost, "/evaluate",
			strings.NewReader(`{"command":"tee","args":"out.txt","agent_id":"agent-1"}`))
		req.Header.Set("Authorization", "Bearer "+bearer)
		req.Header.Set("X-Agent-ID", "agent-1")
		rec := httptest.NewRecorder()
		gw.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden || len(mgr.List()) != 0 {
			t.Errorf("%s: spoofed agent_id: got %d with %d pending, want 403 and none", name, rec.Code, len(mgr.List()))
		}

		// Spoofed header only: the approval names the agent of the credential.
		done := make(chan struct{})
		go func() {
			defer close(done)
			req := httptest.NewRequest(http.MethodPost, "/evaluate",
				strings.NewReader(`{"command":"tee","args":"out.txt"}`))
			req.Header.Set("Authorization", "Bearer "+bearer)
			req.Header.Set("X-Agent-ID", "agent-1")
			gw.ServeHTTP(httptest.NewRecorder(), req)
		}()
		if got := pendingRequest(t, mgr).AgentID; got != "agent-2" {
			t.Errorf("%s: approval names %q, want agent-2", name, got)
		}
		<-done
	}
}

func getenv(t *testing.T, name string) string {
	t.Helper()
	v := os.Getenv(name)
	if v == "" {
		t.Fatalf("%s not set", name)
	}
	return v
}
