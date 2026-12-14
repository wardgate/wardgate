package hub

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/wardgate/wardgate/internal/approval"
	"github.com/wardgate/wardgate/internal/auth"
	"github.com/wardgate/wardgate/internal/grants"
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

// requestAs builds a request authenticated as the given agent.
func requestAs(agentID, method, path, body string) *http.Request {
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	return req.WithContext(auth.WithAgentID(req.Context(), agentID))
}

// pendingAgent waits for one pending approval and returns the agent it names.
func pendingAgent(t *testing.T, mgr *approval.Manager) string {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if list := mgr.List(); len(list) > 0 {
			return list[0].AgentID
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("no pending approval appeared")
	return ""
}

func assertMismatchRefused(t *testing.T, rec *httptest.ResponseRecorder) {
	t.Helper()
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403, got %d: %s", rec.Code, rec.Body.String())
	}
	var resp ConclaveExecResponse
	json.NewDecoder(rec.Body).Decode(&resp)
	if resp.Action != "deny" || resp.Message != auth.BodyAgentMismatchMessage {
		t.Errorf("expected deny with the mismatch message, got %+v", resp)
	}
}

func TestConclaveExecHandler_BodyAgentCannotUseAnotherAgentsGrant(t *testing.T) {
	h := newTestExecHandler(t)
	grantStore := grants.NewStore("")
	grantStore.Add(grants.Grant{
		AgentID: "agent-1",
		Scope:   "conclave:obsidian",
		Match:   grants.GrantMatch{Command: "rm"},
		Action:  "allow",
	})
	h.SetGrantStore(grantStore)

	req := requestAs("agent-2", http.MethodPost, "/obsidian/exec", `{"raw":"rm -rf /tmp/test","agent_id":"agent-1"}`)
	req.Header.Set("X-Agent-ID", "agent-2")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	assertMismatchRefused(t, rec)
}

func TestConclaveExecHandler_GrantOfOtherAgentNotUsedWithoutBodyField(t *testing.T) {
	h := newTestExecHandler(t)
	grantStore := grants.NewStore("")
	grantStore.Add(grants.Grant{
		AgentID: "agent-1",
		Scope:   "conclave:obsidian",
		Match:   grants.GrantMatch{Command: "rm"},
		Action:  "allow",
	})
	h.SetGrantStore(grantStore)

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, requestAs("agent-2", http.MethodPost, "/obsidian/exec", `{"raw":"rm -rf /tmp/test"}`))
	if rec.Code != http.StatusForbidden {
		t.Errorf("expected 403 (policy deny, grant belongs to agent-1), got %d", rec.Code)
	}
}

func TestConclaveExecHandler_BodyAgentMismatchCreatesNoApproval(t *testing.T) {
	h := newTestExecHandler(t)
	mgr := approval.NewManager("http://localhost", 100*time.Millisecond)
	h.SetApprovalManager(mgr)

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, requestAs("agent-2", http.MethodPost, "/obsidian/exec", `{"raw":"tee output.txt","agent_id":"agent-1"}`))

	assertMismatchRefused(t, rec)
	if n := len(mgr.List()); n != 0 {
		t.Errorf("expected no pending approval, got %d", n)
	}
}

func TestConclaveExecHandler_ApprovalNamesAuthenticatedAgent(t *testing.T) {
	for _, body := range []string{
		`{"raw":"tee output.txt"}`,
		`{"raw":"tee output.txt","agent_id":""}`,
		`{"raw":"tee output.txt","agent_id":"agent-2"}`,
	} {
		h := newTestExecHandler(t)
		mgr := approval.NewManager("http://localhost", 300*time.Millisecond)
		h.SetApprovalManager(mgr)

		done := make(chan struct{})
		go func() {
			defer close(done)
			h.ServeHTTP(httptest.NewRecorder(), requestAs("agent-2", http.MethodPost, "/obsidian/exec", body))
		}()
		if got := pendingAgent(t, mgr); got != "agent-2" {
			t.Errorf("body %s: approval names %q, want agent-2", body, got)
		}
		<-done
	}
}

func TestConclaveRunHandler_BodyAgentMismatchCreatesNoApproval(t *testing.T) {
	h := newTestExecHandlerWithCommands(t)
	mgr := approval.NewManager("http://localhost", 100*time.Millisecond)
	h.SetApprovalManager(mgr)

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, requestAs("agent-2", http.MethodPost, "/obsidian/run", `{"command":"grep","args":["TODO"],"agent_id":"agent-1"}`))

	assertMismatchRefused(t, rec)
	if n := len(mgr.List()); n != 0 {
		t.Errorf("expected no pending approval, got %d", n)
	}
}

func TestConclaveRunHandler_ApprovalNamesAuthenticatedAgent(t *testing.T) {
	h := newTestExecHandlerWithCommands(t)
	mgr := approval.NewManager("http://localhost", 300*time.Millisecond)
	h.SetApprovalManager(mgr)

	done := make(chan struct{})
	go func() {
		defer close(done)
		h.ServeHTTP(httptest.NewRecorder(), requestAs("agent-2", http.MethodPost, "/obsidian/run", `{"command":"grep","args":["TODO"],"agent_id":"agent-2"}`))
	}()
	if got := pendingAgent(t, mgr); got != "agent-2" {
		t.Errorf("approval names %q, want agent-2", got)
	}
	<-done
}

func TestConclaveHandlers_RefuseUnauthenticated(t *testing.T) {
	h := newTestExecHandlerWithCommands(t)
	for _, tc := range []struct{ method, path, body string }{
		{http.MethodGet, "/", ""},
		{http.MethodPost, "/obsidian/exec", `{"raw":"ls"}`},
		{http.MethodPost, "/obsidian/run", `{"command":"status"}`},
	} {
		req := httptest.NewRequest(tc.method, tc.path, strings.NewReader(tc.body))
		// A header alone is not an identity: only the auth middleware sets one.
		req.Header.Set("X-Agent-ID", "agent-1")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Errorf("%s %s: expected 401, got %d", tc.method, tc.path, rec.Code)
		}
	}
}
