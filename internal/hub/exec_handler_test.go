package hub

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/wardgate/wardgate/internal/config"
	"github.com/wardgate/wardgate/internal/filter"
	"github.com/wardgate/wardgate/internal/grants"
)

func newTestExecHandler(t *testing.T) *ExecHandler {
	t.Helper()

	// Set up env for hub auth (not used in handler tests, but needed by NewHub)
	os.Setenv("TEST_CONCLAVE_KEY", "test-key")
	t.Cleanup(func() { os.Unsetenv("TEST_CONCLAVE_KEY") })

	hub := NewHub("test", map[string]ConclaveConfig{
		"obsidian": {Name: "obsidian", KeyEnv: "TEST_CONCLAVE_KEY"},
	})

	conclaves := map[string]config.ConclaveConfig{
		"obsidian": {
			Description: "Test vault",
			KeyEnv:      "TEST_CONCLAVE_KEY",
			Cwd:         "/data/vault",
			Rules: []config.Rule{
				{Match: config.Match{Command: "cat"}, Action: "allow"},
				{Match: config.Match{Command: "rg"}, Action: "allow"},
				{Match: config.Match{Command: "tee"}, Action: "ask"},
				{Match: config.Match{Command: "*"}, Action: "deny", Message: "command not allowed"},
			},
		},
	}

	return NewExecHandler(hub, conclaves)
}

func TestConclaveExecHandler_ListConclaves(t *testing.T) {
	h := newTestExecHandler(t)

	req := httptest.NewRequest(http.MethodGet, "/", nil)
	rec := httptest.NewRecorder()

	h.ServeHTTP(rec, asAgent(req))

	if rec.Code != http.StatusOK {
		t.Errorf("expected 200, got %d", rec.Code)
	}

	var resp struct {
		Conclaves []ConclaveListItem `json:"conclaves"`
	}
	json.NewDecoder(rec.Body).Decode(&resp)

	if len(resp.Conclaves) != 1 {
		t.Fatalf("expected 1 conclave, got %d", len(resp.Conclaves))
	}
	if resp.Conclaves[0].Name != "obsidian" {
		t.Errorf("expected conclave 'obsidian', got %q", resp.Conclaves[0].Name)
	}
	if resp.Conclaves[0].Status != "disconnected" {
		t.Errorf("expected status 'disconnected', got %q", resp.Conclaves[0].Status)
	}
	if resp.Conclaves[0].Description != "Test vault" {
		t.Errorf("expected description 'Test vault', got %q", resp.Conclaves[0].Description)
	}
}

func TestConclaveExecHandler_UnknownConclave(t *testing.T) {
	h := newTestExecHandler(t)

	body := `{"raw":"cat file.txt","agent_id":"agent-1"}`
	req := httptest.NewRequest(http.MethodPost, "/unknown/exec", strings.NewReader(body))
	rec := httptest.NewRecorder()

	h.ServeHTTP(rec, asAgent(req))

	if rec.Code != http.StatusNotFound {
		t.Errorf("expected 404, got %d", rec.Code)
	}
}

func TestConclaveExecHandler_PolicyDeny(t *testing.T) {
	h := newTestExecHandler(t)

	body := `{"raw":"rm -rf /","agent_id":"agent-1"}`
	req := httptest.NewRequest(http.MethodPost, "/obsidian/exec", strings.NewReader(body))
	rec := httptest.NewRecorder()

	h.ServeHTTP(rec, asAgent(req))

	if rec.Code != http.StatusForbidden {
		t.Errorf("expected 403, got %d", rec.Code)
	}

	var resp ConclaveExecResponse
	json.NewDecoder(rec.Body).Decode(&resp)
	if resp.Action != "deny" {
		t.Errorf("expected action 'deny', got %q", resp.Action)
	}
}

func TestConclaveExecHandler_PolicyAllow_NotConnected(t *testing.T) {
	h := newTestExecHandler(t)

	body := `{"raw":"cat file.txt","agent_id":"agent-1"}`
	req := httptest.NewRequest(http.MethodPost, "/obsidian/exec", strings.NewReader(body))
	rec := httptest.NewRecorder()

	h.ServeHTTP(rec, asAgent(req))

	// Allowed by policy but conclave is not connected
	if rec.Code != http.StatusServiceUnavailable {
		t.Errorf("expected 503, got %d", rec.Code)
	}

	var resp ConclaveExecResponse
	json.NewDecoder(rec.Body).Decode(&resp)
	if resp.Action != "error" {
		t.Errorf("expected action 'error', got %q", resp.Action)
	}
	if !strings.Contains(resp.Message, "not connected") {
		t.Errorf("expected 'not connected' in message, got %q", resp.Message)
	}
}

func TestConclaveExecHandler_InvalidBody(t *testing.T) {
	h := newTestExecHandler(t)

	req := httptest.NewRequest(http.MethodPost, "/obsidian/exec", strings.NewReader("not json"))
	rec := httptest.NewRecorder()

	h.ServeHTTP(rec, asAgent(req))

	if rec.Code != http.StatusBadRequest {
		t.Errorf("expected 400, got %d", rec.Code)
	}
}

func TestConclaveExecHandler_EmptyCommand(t *testing.T) {
	h := newTestExecHandler(t)

	body := `{"raw":"","agent_id":"agent-1"}`
	req := httptest.NewRequest(http.MethodPost, "/obsidian/exec", strings.NewReader(body))
	rec := httptest.NewRecorder()

	h.ServeHTTP(rec, asAgent(req))

	if rec.Code != http.StatusBadRequest {
		t.Errorf("expected 400, got %d", rec.Code)
	}
}

func TestConclaveExecHandler_PipelineDenyOneSegment(t *testing.T) {
	h := newTestExecHandler(t)

	// Pipeline: rg (allowed) | rm (denied) - gateway parses the raw command
	body := `{"raw":"rg TODO | rm -rf /","agent_id":"agent-1"}`
	req := httptest.NewRequest(http.MethodPost, "/obsidian/exec", strings.NewReader(body))
	rec := httptest.NewRecorder()

	h.ServeHTTP(rec, asAgent(req))

	if rec.Code != http.StatusForbidden {
		t.Errorf("expected 403, got %d", rec.Code)
	}

	var resp ConclaveExecResponse
	json.NewDecoder(rec.Body).Decode(&resp)
	if resp.Action != "deny" {
		t.Errorf("expected action 'deny', got %q", resp.Action)
	}
}

func TestConclaveExecHandler_AskWithoutManager(t *testing.T) {
	h := newTestExecHandler(t)

	body := `{"raw":"tee output.txt","agent_id":"agent-1"}`
	req := httptest.NewRequest(http.MethodPost, "/obsidian/exec", strings.NewReader(body))
	rec := httptest.NewRecorder()

	h.ServeHTTP(rec, asAgent(req))

	// Without approval manager, ask falls back to deny
	if rec.Code != http.StatusForbidden {
		t.Errorf("expected 403, got %d", rec.Code)
	}

	var resp ConclaveExecResponse
	json.NewDecoder(rec.Body).Decode(&resp)
	if resp.Message != "approval required but no approver is configured" {
		t.Errorf("unexpected message: %q", resp.Message)
	}
	if resp.Action != "deny" {
		t.Errorf("expected action 'deny', got %q", resp.Action)
	}
}

func TestConclaveExecHandler_AgentNotAllowed(t *testing.T) {
	// Conclave scoped to [tessa], but agent is "bob"
	os.Setenv("TEST_CONCLAVE_KEY", "test-key")
	t.Cleanup(func() { os.Unsetenv("TEST_CONCLAVE_KEY") })

	hub := NewHub("test", map[string]ConclaveConfig{
		"obsidian": {Name: "obsidian", KeyEnv: "TEST_CONCLAVE_KEY"},
	})

	conclaves := map[string]config.ConclaveConfig{
		"obsidian": {
			Description: "Test vault",
			KeyEnv:      "TEST_CONCLAVE_KEY",
			Cwd:         "/data/vault",
			Agents:      []string{"tessa"},
			Rules: []config.Rule{
				{Match: config.Match{Command: "cat"}, Action: "allow"},
				{Match: config.Match{Command: "*"}, Action: "deny"},
			},
		},
	}

	h := NewExecHandler(hub, conclaves)

	body := `{"raw":"cat file.txt","agent_id":"bob"}`
	req := httptest.NewRequest(http.MethodPost, "/obsidian/exec", strings.NewReader(body))
	req.Header.Set("X-Agent-ID", "bob")
	rec := httptest.NewRecorder()

	h.ServeHTTP(rec, asAgent(req))

	if rec.Code != http.StatusForbidden {
		t.Errorf("expected 403, got %d", rec.Code)
	}

	var resp ConclaveExecResponse
	json.NewDecoder(rec.Body).Decode(&resp)
	if resp.Action != "deny" {
		t.Errorf("expected action 'deny', got %q", resp.Action)
	}
	if !strings.Contains(resp.Message, "not allowed") {
		t.Errorf("expected 'not allowed' in message, got %q", resp.Message)
	}
}

func TestConclaveExecHandler_AgentAllowed(t *testing.T) {
	// Conclave scoped to [tessa], agent is "tessa" -- should proceed to policy evaluation
	os.Setenv("TEST_CONCLAVE_KEY", "test-key")
	t.Cleanup(func() { os.Unsetenv("TEST_CONCLAVE_KEY") })

	hub := NewHub("test", map[string]ConclaveConfig{
		"obsidian": {Name: "obsidian", KeyEnv: "TEST_CONCLAVE_KEY"},
	})

	conclaves := map[string]config.ConclaveConfig{
		"obsidian": {
			Description: "Test vault",
			KeyEnv:      "TEST_CONCLAVE_KEY",
			Cwd:         "/data/vault",
			Agents:      []string{"tessa"},
			Rules: []config.Rule{
				{Match: config.Match{Command: "cat"}, Action: "allow"},
				{Match: config.Match{Command: "*"}, Action: "deny"},
			},
		},
	}

	h := NewExecHandler(hub, conclaves)

	body := `{"raw":"cat file.txt","agent_id":"tessa"}`
	req := httptest.NewRequest(http.MethodPost, "/obsidian/exec", strings.NewReader(body))
	req.Header.Set("X-Agent-ID", "tessa")
	rec := httptest.NewRecorder()

	h.ServeHTTP(rec, asAgent(req))

	// Should NOT get 403 for agent scoping -- should proceed to policy (allow cat) then fail on not-connected
	if rec.Code == http.StatusForbidden {
		t.Errorf("agent 'tessa' should be allowed, got 403")
	}
	// Expect 503 (not connected) since policy allows cat but conclave is offline
	if rec.Code != http.StatusServiceUnavailable {
		t.Errorf("expected 503 (not connected), got %d", rec.Code)
	}
}

func TestConclaveExecHandler_AgentScopeListFiltered(t *testing.T) {
	// List conclaves should only show conclaves the agent is allowed to access
	os.Setenv("TEST_CONCLAVE_KEY", "test-key")
	os.Setenv("TEST_CONCLAVE_KEY2", "test-key2")
	t.Cleanup(func() {
		os.Unsetenv("TEST_CONCLAVE_KEY")
		os.Unsetenv("TEST_CONCLAVE_KEY2")
	})

	hub := NewHub("test", map[string]ConclaveConfig{
		"obsidian": {Name: "obsidian", KeyEnv: "TEST_CONCLAVE_KEY"},
		"code":     {Name: "code", KeyEnv: "TEST_CONCLAVE_KEY2"},
	})

	conclaves := map[string]config.ConclaveConfig{
		"obsidian": {
			Description: "Test vault",
			KeyEnv:      "TEST_CONCLAVE_KEY",
			Agents:      []string{"tessa"},
			Rules:       []config.Rule{{Match: config.Match{Command: "*"}, Action: "deny"}},
		},
		"code": {
			Description: "Code env",
			KeyEnv:      "TEST_CONCLAVE_KEY2",
			Agents:      []string{"bob"},
			Rules:       []config.Rule{{Match: config.Match{Command: "*"}, Action: "deny"}},
		},
	}

	h := NewExecHandler(hub, conclaves)

	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Header.Set("X-Agent-ID", "tessa")
	rec := httptest.NewRecorder()

	h.ServeHTTP(rec, asAgent(req))

	if rec.Code != http.StatusOK {
		t.Errorf("expected 200, got %d", rec.Code)
	}

	var resp struct {
		Conclaves []ConclaveListItem `json:"conclaves"`
	}
	json.NewDecoder(rec.Body).Decode(&resp)

	if len(resp.Conclaves) != 1 {
		t.Fatalf("expected 1 conclave for tessa, got %d", len(resp.Conclaves))
	}
	if resp.Conclaves[0].Name != "obsidian" {
		t.Errorf("expected conclave 'obsidian', got %q", resp.Conclaves[0].Name)
	}
}

func TestConclaveExecHandler_GrantOverridesPolicy(t *testing.T) {
	// Static policy denies "rm", but an active grant for "rm" on conclave:obsidian should allow it
	os.Setenv("TEST_CONCLAVE_KEY", "test-key")
	t.Cleanup(func() { os.Unsetenv("TEST_CONCLAVE_KEY") })

	h := newTestExecHandler(t)

	// Add a grant that allows "rm" on conclave:obsidian
	grantStore := grants.NewStore("")
	grantStore.Add(grants.Grant{
		AgentID: "agent-1",
		Scope:   "conclave:obsidian",
		Match:   grants.GrantMatch{Command: "rm"},
		Action:  "allow",
		Reason:  "test grant",
	})
	h.SetGrantStore(grantStore)

	body := `{"raw":"rm -rf /tmp/test","agent_id":"agent-1"}`
	req := httptest.NewRequest(http.MethodPost, "/obsidian/exec", strings.NewReader(body))
	req.Header.Set("X-Agent-ID", "agent-1")
	rec := httptest.NewRecorder()

	h.ServeHTTP(rec, asAgent(req))

	// Should NOT be 403 (denied by policy) -- grant should override
	// Expect 503 (not connected) since the conclave is offline
	if rec.Code == http.StatusForbidden {
		t.Error("grant should override static policy deny")
	}
	if rec.Code != http.StatusServiceUnavailable {
		t.Errorf("expected 503 (not connected), got %d", rec.Code)
	}
}

func TestConclaveExecHandler_ExpiredGrantFallsThrough(t *testing.T) {
	os.Setenv("TEST_CONCLAVE_KEY", "test-key")
	t.Cleanup(func() { os.Unsetenv("TEST_CONCLAVE_KEY") })

	h := newTestExecHandler(t)

	// Add an expired grant
	expired := time.Now().Add(-1 * time.Hour)
	grantStore := grants.NewStore("")
	grantStore.Add(grants.Grant{
		AgentID:   "agent-1",
		Scope:     "conclave:obsidian",
		Match:     grants.GrantMatch{Command: "rm"},
		Action:    "allow",
		ExpiresAt: &expired,
	})
	h.SetGrantStore(grantStore)

	body := `{"raw":"rm -rf /","agent_id":"agent-1"}`
	req := httptest.NewRequest(http.MethodPost, "/obsidian/exec", strings.NewReader(body))
	req.Header.Set("X-Agent-ID", "agent-1")
	rec := httptest.NewRecorder()

	h.ServeHTTP(rec, asAgent(req))

	// Expired grant should not override -- static policy should deny
	if rec.Code != http.StatusForbidden {
		t.Errorf("expected 403 (expired grant falls through to deny), got %d", rec.Code)
	}
}

func TestConclaveExecHandler_MethodNotAllowed(t *testing.T) {
	h := newTestExecHandler(t)

	req := httptest.NewRequest(http.MethodPut, "/obsidian/exec", nil)
	rec := httptest.NewRecorder()

	h.ServeHTTP(rec, asAgent(req))

	if rec.Code != http.StatusMethodNotAllowed {
		t.Errorf("expected 405, got %d", rec.Code)
	}
}

// --- /run endpoint tests (command templates) ---

func newTestExecHandlerWithCommands(t *testing.T) *ExecHandler {
	t.Helper()

	os.Setenv("TEST_CONCLAVE_KEY", "test-key")
	t.Cleanup(func() { os.Unsetenv("TEST_CONCLAVE_KEY") })

	hub := NewHub("test", map[string]ConclaveConfig{
		"obsidian": {Name: "obsidian", KeyEnv: "TEST_CONCLAVE_KEY"},
	})

	conclaves := map[string]config.ConclaveConfig{
		"obsidian": {
			Description: "Test vault",
			KeyEnv:      "TEST_CONCLAVE_KEY",
			Cwd:         "/data/vault",
			Commands: map[string]config.CommandDef{
				"search": {
					Description: "Search notes by filename",
					Template:    "find . -iname {query}",
					Args:        []config.CommandArg{{Name: "query", Description: "Filename pattern"}},
				},
				"grep": {
					Description: "Search note contents",
					Template:    "rg {pattern} | grep -v SECRET1 | grep -v SECRET2",
					Args:        []config.CommandArg{{Name: "pattern", Description: "Text pattern"}},
					Action:      "ask",
				},
				"status": {
					Description: "Show vault status",
					Template:    "ls -la",
				},
			},
			Rules: []config.Rule{
				{Match: config.Match{Command: "*"}, Action: "deny"},
			},
		},
	}

	return NewExecHandler(hub, conclaves)
}

func TestConclaveRunHandler_AllowNotConnected(t *testing.T) {
	h := newTestExecHandlerWithCommands(t)

	body := `{"command":"search","args":["*.md"]}`
	req := httptest.NewRequest(http.MethodPost, "/obsidian/run", strings.NewReader(body))
	req.Header.Set("X-Agent-ID", "agent-1")
	rec := httptest.NewRecorder()

	h.ServeHTTP(rec, asAgent(req))

	// Command is defined and allowed, but conclave is offline
	if rec.Code != http.StatusServiceUnavailable {
		t.Errorf("expected 503, got %d", rec.Code)
	}

	var resp ConclaveExecResponse
	json.NewDecoder(rec.Body).Decode(&resp)
	if !strings.Contains(resp.Message, "not connected") {
		t.Errorf("expected 'not connected' message, got %q", resp.Message)
	}
}

func TestConclaveRunHandler_NoArgsCommand(t *testing.T) {
	h := newTestExecHandlerWithCommands(t)

	body := `{"command":"status"}`
	req := httptest.NewRequest(http.MethodPost, "/obsidian/run", strings.NewReader(body))
	req.Header.Set("X-Agent-ID", "agent-1")
	rec := httptest.NewRecorder()

	h.ServeHTTP(rec, asAgent(req))

	// No args needed, allowed, but conclave is offline
	if rec.Code != http.StatusServiceUnavailable {
		t.Errorf("expected 503, got %d", rec.Code)
	}
}

func TestConclaveRunHandler_UnknownCommand(t *testing.T) {
	h := newTestExecHandlerWithCommands(t)

	body := `{"command":"nonexistent","args":["foo"]}`
	req := httptest.NewRequest(http.MethodPost, "/obsidian/run", strings.NewReader(body))
	req.Header.Set("X-Agent-ID", "agent-1")
	rec := httptest.NewRecorder()

	h.ServeHTTP(rec, asAgent(req))

	if rec.Code != http.StatusBadRequest {
		t.Errorf("expected 400, got %d", rec.Code)
	}

	var resp ConclaveExecResponse
	json.NewDecoder(rec.Body).Decode(&resp)
	if !strings.Contains(resp.Message, "nonexistent") {
		t.Errorf("expected error mentioning command name, got %q", resp.Message)
	}
}

func TestConclaveRunHandler_WrongArgCount(t *testing.T) {
	h := newTestExecHandlerWithCommands(t)

	body := `{"command":"search","args":["*.md","extra"]}`
	req := httptest.NewRequest(http.MethodPost, "/obsidian/run", strings.NewReader(body))
	req.Header.Set("X-Agent-ID", "agent-1")
	rec := httptest.NewRecorder()

	h.ServeHTTP(rec, asAgent(req))

	if rec.Code != http.StatusBadRequest {
		t.Errorf("expected 400, got %d", rec.Code)
	}
}

func TestConclaveRunHandler_AskWithoutManager(t *testing.T) {
	h := newTestExecHandlerWithCommands(t)

	body := `{"command":"grep","args":["TODO"]}`
	req := httptest.NewRequest(http.MethodPost, "/obsidian/run", strings.NewReader(body))
	req.Header.Set("X-Agent-ID", "agent-1")
	rec := httptest.NewRecorder()

	h.ServeHTTP(rec, asAgent(req))

	if rec.Code != http.StatusForbidden {
		t.Errorf("expected 403, got %d", rec.Code)
	}
	var resp ConclaveExecResponse
	json.NewDecoder(rec.Body).Decode(&resp)
	if resp.Action != "deny" || resp.Message != "approval required but no approver is configured" {
		t.Errorf("unexpected response: %+v", resp)
	}
}

func TestConclaveRunHandler_UnknownConclave(t *testing.T) {
	h := newTestExecHandlerWithCommands(t)

	body := `{"command":"search","args":["*.md"]}`
	req := httptest.NewRequest(http.MethodPost, "/unknown/run", strings.NewReader(body))
	req.Header.Set("X-Agent-ID", "agent-1")
	rec := httptest.NewRecorder()

	h.ServeHTTP(rec, asAgent(req))

	if rec.Code != http.StatusNotFound {
		t.Errorf("expected 404, got %d", rec.Code)
	}
}

func TestConclaveRunHandler_AgentNotAllowed(t *testing.T) {
	os.Setenv("TEST_CONCLAVE_KEY", "test-key")
	t.Cleanup(func() { os.Unsetenv("TEST_CONCLAVE_KEY") })

	hub := NewHub("test", map[string]ConclaveConfig{
		"obsidian": {Name: "obsidian", KeyEnv: "TEST_CONCLAVE_KEY"},
	})

	conclaves := map[string]config.ConclaveConfig{
		"obsidian": {
			KeyEnv: "TEST_CONCLAVE_KEY",
			Agents: []string{"tessa"},
			Commands: map[string]config.CommandDef{
				"search": {Template: "find . -iname {q}", Args: []config.CommandArg{{Name: "q"}}},
			},
		},
	}

	h := NewExecHandler(hub, conclaves)

	body := `{"command":"search","args":["*.md"]}`
	req := httptest.NewRequest(http.MethodPost, "/obsidian/run", strings.NewReader(body))
	req.Header.Set("X-Agent-ID", "bob")
	rec := httptest.NewRecorder()

	h.ServeHTTP(rec, asAgent(req))

	if rec.Code != http.StatusForbidden {
		t.Errorf("expected 403, got %d", rec.Code)
	}
}

func TestConclaveRunHandler_InvalidBody(t *testing.T) {
	h := newTestExecHandlerWithCommands(t)

	req := httptest.NewRequest(http.MethodPost, "/obsidian/run", strings.NewReader("not json"))
	req.Header.Set("X-Agent-ID", "agent-1")
	rec := httptest.NewRecorder()

	h.ServeHTTP(rec, asAgent(req))

	if rec.Code != http.StatusBadRequest {
		t.Errorf("expected 400, got %d", rec.Code)
	}
}

func TestConclaveRunHandler_MissingCommandField(t *testing.T) {
	h := newTestExecHandlerWithCommands(t)

	body := `{"args":["*.md"]}`
	req := httptest.NewRequest(http.MethodPost, "/obsidian/run", strings.NewReader(body))
	req.Header.Set("X-Agent-ID", "agent-1")
	rec := httptest.NewRecorder()

	h.ServeHTTP(rec, asAgent(req))

	if rec.Code != http.StatusBadRequest {
		t.Errorf("expected 400, got %d", rec.Code)
	}
}

func TestConclaveListHandler_IncludesCommands(t *testing.T) {
	h := newTestExecHandlerWithCommands(t)

	req := httptest.NewRequest(http.MethodGet, "/", nil)
	rec := httptest.NewRecorder()

	h.ServeHTTP(rec, asAgent(req))

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rec.Code)
	}

	var resp struct {
		Conclaves []struct {
			Name     string `json:"name"`
			Commands []struct {
				Name        string `json:"name"`
				Description string `json:"description"`
				Args        []struct {
					Name        string `json:"name"`
					Description string `json:"description"`
				} `json:"args"`
			} `json:"commands"`
		} `json:"conclaves"`
	}
	json.NewDecoder(rec.Body).Decode(&resp)

	if len(resp.Conclaves) != 1 {
		t.Fatalf("expected 1 conclave, got %d", len(resp.Conclaves))
	}

	commands := resp.Conclaves[0].Commands
	if len(commands) != 3 {
		t.Fatalf("expected 3 commands, got %d", len(commands))
	}

	// Find the search command
	found := false
	for _, cmd := range commands {
		if cmd.Name == "search" {
			found = true
			if cmd.Description != "Search notes by filename" {
				t.Errorf("unexpected description: %s", cmd.Description)
			}
			if len(cmd.Args) != 1 || cmd.Args[0].Name != "query" {
				t.Errorf("unexpected args: %v", cmd.Args)
			}
		}
	}
	if !found {
		t.Error("expected to find 'search' command in list")
	}
}

// --- validatePathArgs tests ---

func TestValidatePathArgs_AllowedPath(t *testing.T) {
	args := []config.CommandArg{
		{Name: "file", Type: "path", AllowedPaths: []string{"notes/**"}},
	}
	msg, ok := validatePathArgs(args, []string{"notes/todo.md"})
	if !ok {
		t.Errorf("expected allowed, got denied: %s", msg)
	}
}

func TestValidatePathArgs_DisallowedPath(t *testing.T) {
	args := []config.CommandArg{
		{Name: "file", Type: "path", AllowedPaths: []string{"notes/**"}},
	}
	msg, ok := validatePathArgs(args, []string{"private/secret.txt"})
	if ok {
		t.Error("expected denied for path outside allowed_paths")
	}
	if !strings.Contains(msg, "not in allowed paths") {
		t.Errorf("expected 'not in allowed paths' message, got %q", msg)
	}
}

func TestValidatePathArgs_TraversalRejected(t *testing.T) {
	args := []config.CommandArg{
		{Name: "file", Type: "path", AllowedPaths: []string{"**"}},
	}
	msg, ok := validatePathArgs(args, []string{"../etc/passwd"})
	if ok {
		t.Error("expected denied for path traversal")
	}
	if !strings.Contains(msg, "traversal") {
		t.Errorf("expected 'traversal' in message, got %q", msg)
	}
}

func TestValidatePathArgs_AbsoluteRejected(t *testing.T) {
	args := []config.CommandArg{
		{Name: "file", Type: "path", AllowedPaths: []string{"**"}},
	}
	msg, ok := validatePathArgs(args, []string{"/etc/passwd"})
	if ok {
		t.Error("expected denied for absolute path")
	}
	if !strings.Contains(msg, "absolute") {
		t.Errorf("expected 'absolute' in message, got %q", msg)
	}
}

func TestValidatePathArgs_NonPathArgUnaffected(t *testing.T) {
	args := []config.CommandArg{
		{Name: "file", Type: "path", AllowedPaths: []string{"notes/**"}},
		{Name: "old_text"}, // no type: path
		{Name: "new_text"}, // no type: path
	}
	_, ok := validatePathArgs(args, []string{"notes/todo.md", "anything ../../../etc", "/absolute/is/fine/here"})
	if !ok {
		t.Error("non-path args should not be validated")
	}
}

func TestValidatePathArgs_NoAllowedPaths(t *testing.T) {
	// type: path but no allowed_paths -> no validation (permissive)
	args := []config.CommandArg{
		{Name: "file", Type: "path"},
	}
	_, ok := validatePathArgs(args, []string{"anything/goes.txt"})
	if !ok {
		t.Error("expected allowed when no allowed_paths configured")
	}
}

func TestValidatePathArgs_MultipleAllowedPaths(t *testing.T) {
	args := []config.CommandArg{
		{Name: "file", Type: "path", AllowedPaths: []string{"notes/**", "config/**"}},
	}

	tests := []struct {
		path   string
		expect bool
	}{
		{"notes/todo.md", true},
		{"config/app.yaml", true},
		{"private/secret.txt", false},
	}

	for _, tt := range tests {
		_, ok := validatePathArgs(args, []string{tt.path})
		if ok != tt.expect {
			t.Errorf("path %q: expected ok=%v, got ok=%v", tt.path, tt.expect, ok)
		}
	}
}

// --- resolveCommandAction tests ---

func TestResolveCommandAction_NoRulesFallback(t *testing.T) {
	cmdDef := config.CommandDef{Action: "ask"}
	action := resolveCommandAction(cmdDef, []string{"notes/todo.md"})
	if action != "ask" {
		t.Errorf("expected 'ask', got %q", action)
	}
}

func TestResolveCommandAction_NoRulesNoActionDefaultAllow(t *testing.T) {
	cmdDef := config.CommandDef{}
	action := resolveCommandAction(cmdDef, nil)
	if action != "allow" {
		t.Errorf("expected 'allow' default, got %q", action)
	}
}

func TestResolveCommandAction_RulesMatchAllow(t *testing.T) {
	cmdDef := config.CommandDef{
		Args: []config.CommandArg{{Name: "file"}},
		Rules: []config.CommandRule{
			{Match: map[string]string{"file": "notes/**"}, Action: "allow"},
		},
	}
	action := resolveCommandAction(cmdDef, []string{"notes/todo.md"})
	if action != "allow" {
		t.Errorf("expected 'allow', got %q", action)
	}
}

func TestResolveCommandAction_RulesMatchAsk(t *testing.T) {
	cmdDef := config.CommandDef{
		Args: []config.CommandArg{{Name: "file"}},
		Rules: []config.CommandRule{
			{Match: map[string]string{"file": "config/**"}, Action: "ask"},
		},
	}
	action := resolveCommandAction(cmdDef, []string{"config/app.yaml"})
	if action != "ask" {
		t.Errorf("expected 'ask', got %q", action)
	}
}

func TestResolveCommandAction_RulesNoMatchDefaultDeny(t *testing.T) {
	cmdDef := config.CommandDef{
		Args: []config.CommandArg{{Name: "file"}},
		Rules: []config.CommandRule{
			{Match: map[string]string{"file": "notes/**"}, Action: "allow"},
		},
	}
	action := resolveCommandAction(cmdDef, []string{"private/secret.txt"})
	if action != "deny" {
		t.Errorf("expected 'deny' (default when rules present, no match), got %q", action)
	}
}

func TestResolveCommandAction_DenyAction(t *testing.T) {
	cmdDef := config.CommandDef{Action: "deny"}
	action := resolveCommandAction(cmdDef, nil)
	if action != "deny" {
		t.Errorf("expected 'deny', got %q", action)
	}
}

// --- filterOutput tests ---

func boolPtr(b bool) *bool { return &b }

func TestFilterOutput_BlockAction(t *testing.T) {
	f, err := filter.New(filter.Config{
		Enabled:  true,
		Patterns: []string{"api_keys"},
		Action:   filter.ActionBlock,
	})
	if err != nil {
		t.Fatalf("failed to create filter: %v", err)
	}

	h := &ExecHandler{}
	stdout := "Here is a key: sk-1234567890abcdefghijklmnop"
	stderr := ""

	outStdout, outStderr, blocked := h.filterOutput(f, stdout, stderr)
	if blocked == nil {
		t.Fatal("expected output to be blocked")
	}
	if blocked.Action != "deny" {
		t.Errorf("expected action 'deny', got %q", blocked.Action)
	}
	if !strings.Contains(blocked.Message, "output blocked") {
		t.Errorf("expected 'output blocked' in message, got %q", blocked.Message)
	}
	if outStdout != "" || outStderr != "" {
		t.Error("expected empty stdout/stderr when blocked")
	}
}

func TestFilterOutput_RedactAction(t *testing.T) {
	f, err := filter.New(filter.Config{
		Enabled:     true,
		Patterns:    []string{"api_keys"},
		Action:      filter.ActionRedact,
		Replacement: "[REDACTED]",
	})
	if err != nil {
		t.Fatalf("failed to create filter: %v", err)
	}

	h := &ExecHandler{}
	stdout := "key is sk-1234567890abcdefghijklmnop end"
	stderr := "err sk-aaaabbbbccccddddeeeeffffgggg"

	outStdout, outStderr, blocked := h.filterOutput(f, stdout, stderr)
	if blocked != nil {
		t.Fatalf("expected no block, got: %v", blocked)
	}
	if strings.Contains(outStdout, "sk-") {
		t.Errorf("expected key redacted from stdout, got %q", outStdout)
	}
	if !strings.Contains(outStdout, "[REDACTED]") {
		t.Errorf("expected [REDACTED] in stdout, got %q", outStdout)
	}
	if strings.Contains(outStderr, "sk-") {
		t.Errorf("expected key redacted from stderr, got %q", outStderr)
	}
}

func TestFilterOutput_LogAction(t *testing.T) {
	f, err := filter.New(filter.Config{
		Enabled:  true,
		Patterns: []string{"api_keys"},
		Action:   filter.ActionLog,
	})
	if err != nil {
		t.Fatalf("failed to create filter: %v", err)
	}

	h := &ExecHandler{}
	stdout := "key is sk-1234567890abcdefghijklmnop"
	stderr := ""

	outStdout, outStderr, blocked := h.filterOutput(f, stdout, stderr)
	if blocked != nil {
		t.Fatal("log action should not block")
	}
	// Log action returns content unchanged
	if outStdout != stdout {
		t.Errorf("expected unchanged stdout, got %q", outStdout)
	}
	if outStderr != stderr {
		t.Errorf("expected unchanged stderr, got %q", outStderr)
	}
}

func TestFilterOutput_NoFilter(t *testing.T) {
	h := &ExecHandler{}
	stdout := "key is sk-1234567890abcdefghijklmnop"
	stderr := "some error"

	outStdout, outStderr, blocked := h.filterOutput(nil, stdout, stderr)
	if blocked != nil {
		t.Fatal("nil filter should not block")
	}
	if outStdout != stdout || outStderr != stderr {
		t.Error("nil filter should pass through unchanged")
	}
}

func TestFilterOutput_DisabledFilter(t *testing.T) {
	f, err := filter.New(filter.Config{
		Enabled: false,
	})
	if err != nil {
		t.Fatalf("failed to create filter: %v", err)
	}

	h := &ExecHandler{}
	stdout := "key is sk-1234567890abcdefghijklmnop"

	outStdout, _, blocked := h.filterOutput(f, stdout, "")
	if blocked != nil {
		t.Fatal("disabled filter should not block")
	}
	if outStdout != stdout {
		t.Error("disabled filter should pass through unchanged")
	}
}

func TestFilterOutput_NoMatchPassthrough(t *testing.T) {
	f, err := filter.New(filter.Config{
		Enabled:  true,
		Patterns: []string{"api_keys"},
		Action:   filter.ActionBlock,
	})
	if err != nil {
		t.Fatalf("failed to create filter: %v", err)
	}

	h := &ExecHandler{}
	stdout := "hello world, no sensitive data here"

	outStdout, _, blocked := h.filterOutput(f, stdout, "")
	if blocked != nil {
		t.Fatal("no matches should not block")
	}
	if outStdout != stdout {
		t.Error("no matches should pass through unchanged")
	}
}

// --- resolveFilter tests ---

func TestResolveFilter_ConclaveDefault(t *testing.T) {
	os.Setenv("TEST_CONCLAVE_KEY", "test-key")
	t.Cleanup(func() { os.Unsetenv("TEST_CONCLAVE_KEY") })

	hub := NewHub("test", map[string]ConclaveConfig{
		"vault": {Name: "vault", KeyEnv: "TEST_CONCLAVE_KEY"},
	})

	conclaves := map[string]config.ConclaveConfig{
		"vault": {
			KeyEnv: "TEST_CONCLAVE_KEY",
			Filter: &config.FilterConfig{
				Enabled:  boolPtr(true),
				Patterns: []string{"api_keys"},
				Action:   "block",
			},
		},
	}

	h := NewExecHandler(hub, conclaves)

	f := h.resolveFilter("vault", nil)
	if f == nil {
		t.Fatal("expected conclave default filter")
	}
	if !f.Enabled() {
		t.Error("expected filter to be enabled")
	}
}

func TestResolveFilter_CommandOverride(t *testing.T) {
	os.Setenv("TEST_CONCLAVE_KEY", "test-key")
	t.Cleanup(func() { os.Unsetenv("TEST_CONCLAVE_KEY") })

	hub := NewHub("test", map[string]ConclaveConfig{
		"vault": {Name: "vault", KeyEnv: "TEST_CONCLAVE_KEY"},
	})

	conclaves := map[string]config.ConclaveConfig{
		"vault": {
			KeyEnv: "TEST_CONCLAVE_KEY",
			Filter: &config.FilterConfig{
				Enabled:  boolPtr(true),
				Patterns: []string{"api_keys"},
				Action:   "block",
			},
		},
	}

	h := NewExecHandler(hub, conclaves)

	// Command disables filter
	cmdFilter := &config.FilterConfig{Enabled: boolPtr(false)}
	f := h.resolveFilter("vault", cmdFilter)
	if f == nil {
		t.Fatal("expected non-nil filter (disabled)")
	}
	if f.Enabled() {
		t.Error("command override should disable the filter")
	}
}

func TestResolveFilter_NoFilter(t *testing.T) {
	os.Setenv("TEST_CONCLAVE_KEY", "test-key")
	t.Cleanup(func() { os.Unsetenv("TEST_CONCLAVE_KEY") })

	hub := NewHub("test", map[string]ConclaveConfig{
		"vault": {Name: "vault", KeyEnv: "TEST_CONCLAVE_KEY"},
	})

	conclaves := map[string]config.ConclaveConfig{
		"vault": {
			KeyEnv: "TEST_CONCLAVE_KEY",
			// No filter configured
		},
	}

	h := NewExecHandler(hub, conclaves)

	f := h.resolveFilter("vault", nil)
	if f != nil {
		t.Error("expected nil filter when none configured")
	}
}

func TestResolveFilter_CommandInheritsConclaveFilter(t *testing.T) {
	os.Setenv("TEST_CONCLAVE_KEY", "test-key")
	t.Cleanup(func() { os.Unsetenv("TEST_CONCLAVE_KEY") })

	hub := NewHub("test", map[string]ConclaveConfig{
		"vault": {Name: "vault", KeyEnv: "TEST_CONCLAVE_KEY"},
	})

	conclaves := map[string]config.ConclaveConfig{
		"vault": {
			KeyEnv: "TEST_CONCLAVE_KEY",
			Filter: &config.FilterConfig{
				Enabled:  boolPtr(true),
				Patterns: []string{"api_keys"},
				Action:   "block",
			},
		},
	}

	h := NewExecHandler(hub, conclaves)

	// nil cmdFilter = inherit conclave
	f := h.resolveFilter("vault", nil)
	if f == nil {
		t.Fatal("expected to inherit conclave filter")
	}
	if f.Action() != filter.ActionBlock {
		t.Errorf("expected block action, got %v", f.Action())
	}
}

// --- configToFilter tests ---

func TestConfigToFilter_Nil(t *testing.T) {
	f, err := configToFilter(nil)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if f != nil {
		t.Error("expected nil filter for nil config")
	}
}

func TestConfigToFilter_EnabledDefaultsTrue(t *testing.T) {
	cfg := &config.FilterConfig{
		Patterns: []string{"api_keys"},
		Action:   "block",
	}
	f, err := configToFilter(cfg)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !f.Enabled() {
		t.Error("expected filter enabled by default")
	}
}

func TestConfigToFilter_ExplicitDisabled(t *testing.T) {
	cfg := &config.FilterConfig{
		Enabled: boolPtr(false),
	}
	f, err := configToFilter(cfg)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if f.Enabled() {
		t.Error("expected filter disabled")
	}
}
