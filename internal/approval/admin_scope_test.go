package approval

import (
	"bytes"
	"context"
	"encoding/json"
	"log"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/wardgate/wardgate/internal/grants"
)

const (
	testAdminKey  = "secret-admin-key"
	testReadKey   = "secret-read-key"
	testDecideKey = "secret-decide-key"
)

func newScopedHandler(m *Manager, adminKey string) *AdminHandler {
	h := NewAdminHandler(m, adminKey)
	h.SetReadKey(testReadKey)
	h.SetDecideKey(testDecideKey)
	return h
}

func doRequest(h http.Handler, method, path, key string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, path, nil)
	if key != "" {
		req.Header.Set("Authorization", "Bearer "+key)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

// startPending creates one pending approval and returns its ID plus a channel
// that receives the outcome once it is decided.
func startPending(t *testing.T, m *Manager) (string, chan bool) {
	t.Helper()
	result := make(chan bool, 1)
	go func() {
		approved, _ := m.RequestApprovalWithContent(context.Background(), ApprovalRequest{
			Endpoint: "test-api",
			Method:   "POST",
			Path:     "/tasks",
			AgentID:  "agent-1",
		})
		result <- approved
	}()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if id, ok := m.GetPending(); ok {
			return id, result
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("pending request was not created")
	return "", nil
}

// TestAdminRoutes_ScopeTable walks every registered admin API route and checks
// which keys may use it. A route added to adminRoutes without an entry here
// fails this test, so every new route needs an explicit scope decision.
func TestAdminRoutes_ScopeTable(t *testing.T) {
	both := []KeyScope{ScopeRead, ScopeDecide}
	decide := []KeyScope{ScopeDecide}
	cases := map[string]struct {
		method string
		path   string
		scopes []KeyScope
	}{
		"approvals.list":    {http.MethodGet, "/ui/api/approvals", both},
		"approvals.get":     {http.MethodGet, "/ui/api/approvals/abc123", both},
		"approvals.approve": {http.MethodPost, "/ui/api/approvals/abc123/approve", decide},
		"approvals.deny":    {http.MethodPost, "/ui/api/approvals/abc123/deny", decide},
		"history":           {http.MethodGet, "/ui/api/history", nil},
		"logs":              {http.MethodGet, "/ui/api/logs", nil},
		"logs.filters":      {http.MethodGet, "/ui/api/logs/filters", nil},
		"grants.list":       {http.MethodGet, "/ui/api/grants", nil},
		"grants.add":        {http.MethodPost, "/ui/api/grants", nil},
		"grants.revoke":     {http.MethodDelete, "/ui/api/grants/grant_abc", nil},
	}

	if len(adminRoutes) == 0 {
		t.Fatal("no admin routes registered")
	}

	seen := map[string]bool{}
	for _, rt := range adminRoutes {
		seen[rt.name] = true
		tc, ok := cases[rt.name]
		if !ok {
			t.Errorf("route %q has no scope decision in this test: add it to the table", rt.name)
			continue
		}
		if rt.method != tc.method || !rt.match(tc.path) {
			t.Errorf("route %q: test path %s %s does not match the route", rt.name, tc.method, tc.path)
		}
		if got := findAdminRoute(tc.method, tc.path); got == nil || got.name != rt.name {
			t.Errorf("route %q: %s %s resolves to another route", rt.name, tc.method, tc.path)
		}

		allowed := map[KeyScope]bool{}
		for _, s := range tc.scopes {
			allowed[s] = true
		}
		for _, s := range rt.scopes {
			if !allowed[s] {
				t.Errorf("route %q allows scope %v, which this test does not expect", rt.name, s)
			}
		}

		for _, key := range []struct {
			name  string
			key   string
			scope KeyScope
		}{
			{"read", testReadKey, ScopeRead},
			{"decide", testDecideKey, ScopeDecide},
		} {
			m := NewManager("http://localhost:8080", 5*time.Second)
			h := newScopedHandler(m, testAdminKey)
			h.SetGrantStore(grants.NewStore(t.TempDir() + "/grants.json"))
			rec := doRequest(h, tc.method, tc.path, key.key)
			if allowed[key.scope] {
				if rec.Code == http.StatusUnauthorized || rec.Code == http.StatusForbidden {
					t.Errorf("route %q: %s key should be allowed, got %d", rt.name, key.name, rec.Code)
				}
			} else if rec.Code != http.StatusForbidden {
				t.Errorf("route %q: %s key should get 403, got %d", rt.name, key.name, rec.Code)
			}
		}

		// The admin key keeps access to every route.
		m := NewManager("http://localhost:8080", 5*time.Second)
		h := newScopedHandler(m, testAdminKey)
		h.SetGrantStore(grants.NewStore(t.TempDir() + "/grants.json"))
		rec := doRequest(h, tc.method, tc.path, testAdminKey)
		if rec.Code == http.StatusUnauthorized || rec.Code == http.StatusForbidden {
			t.Errorf("route %q: admin key should be allowed, got %d", rt.name, rec.Code)
		}
	}

	for name := range cases {
		if !seen[name] {
			t.Errorf("test lists route %q, which is not registered", name)
		}
	}
}

func TestAdminHandler_ScopedKeysRefusedOnUnknownRoutes(t *testing.T) {
	m := NewManager("http://localhost:8080", 5*time.Second)
	h := newScopedHandler(m, testAdminKey)

	probes := []struct{ method, path string }{
		{http.MethodGet, "/ui/api/unknown"},
		{http.MethodPut, "/ui/api/approvals"},
		{http.MethodDelete, "/ui/api/approvals/abc123"},
		{http.MethodPost, "/ui/api/approvals/abc123"},
		{http.MethodGet, "/ui/api/grants/grant_abc"},
	}
	for _, p := range probes {
		for _, key := range []string{testReadKey, testDecideKey} {
			if rec := doRequest(h, p.method, p.path, key); rec.Code != http.StatusForbidden {
				t.Errorf("%s %s with scoped key: expected 403, got %d", p.method, p.path, rec.Code)
			}
		}
		// The admin key keeps today's behaviour for unknown routes.
		if rec := doRequest(h, p.method, p.path, testAdminKey); rec.Code != http.StatusNotFound {
			t.Errorf("%s %s with admin key: expected 404, got %d", p.method, p.path, rec.Code)
		}
	}
}

func TestAdminHandler_ReadKeyListAndGet(t *testing.T) {
	m := NewManager("http://localhost:8080", 5*time.Second)
	h := newScopedHandler(m, testAdminKey)
	id, _ := startPending(t, m)

	rec := doRequest(h, http.MethodGet, "/ui/api/approvals", testReadKey)
	if rec.Code != http.StatusOK {
		t.Fatalf("list: expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	var list struct {
		Approvals []RequestView `json:"approvals"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &list); err != nil {
		t.Fatalf("list: bad JSON: %v", err)
	}
	if len(list.Approvals) != 1 || list.Approvals[0].ID != id {
		t.Errorf("list: expected the pending request, got %+v", list.Approvals)
	}

	rec = doRequest(h, http.MethodGet, "/ui/api/approvals/"+id, testReadKey)
	if rec.Code != http.StatusOK {
		t.Fatalf("get: expected 200, got %d: %s", rec.Code, rec.Body.String())
	}

	// Read key cannot decide.
	rec = doRequest(h, http.MethodPost, "/ui/api/approvals/"+id+"/approve", testReadKey)
	if rec.Code != http.StatusForbidden {
		t.Errorf("approve with read key: expected 403, got %d", rec.Code)
	}
	if req, _ := m.Get(id); req.Status != Pending {
		t.Errorf("request should still be pending, got %s", req.Status)
	}
	m.DenyByID(id)
}

func TestAdminHandler_DecideKeyApproveAndDeny(t *testing.T) {
	m := NewManager("http://localhost:8080", 5*time.Second)
	h := newScopedHandler(m, testAdminKey)

	id, result := startPending(t, m)
	if rec := doRequest(h, http.MethodGet, "/ui/api/approvals", testDecideKey); rec.Code != http.StatusOK {
		t.Errorf("list with decide key: expected 200, got %d", rec.Code)
	}
	if rec := doRequest(h, http.MethodGet, "/ui/api/approvals/"+id, testDecideKey); rec.Code != http.StatusOK {
		t.Errorf("get with decide key: expected 200, got %d", rec.Code)
	}
	if rec := doRequest(h, http.MethodPost, "/ui/api/approvals/"+id+"/approve", testDecideKey); rec.Code != http.StatusOK {
		t.Fatalf("approve with decide key: expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	if !<-result {
		t.Error("expected request to be approved")
	}

	id, result = startPending(t, m)
	if rec := doRequest(h, http.MethodPost, "/ui/api/approvals/"+id+"/deny", testDecideKey); rec.Code != http.StatusOK {
		t.Fatalf("deny with decide key: expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	if <-result {
		t.Error("expected request to be denied")
	}
}

// An approval with ?grant= creates a standing grant. A decide key may decide
// single requests only, so it must not be able to create grants this way.
func TestAdminHandler_DecideKeyCannotGrant(t *testing.T) {
	m := NewManager("http://localhost:8080", 5*time.Second)
	h := newScopedHandler(m, testAdminKey)
	gs := grants.NewStore(t.TempDir() + "/grants.json")
	h.SetGrantStore(gs)

	id, _ := startPending(t, m)
	for _, grant := range []string{"always", "10m"} {
		rec := doRequest(h, http.MethodPost, "/ui/api/approvals/"+id+"/approve?grant="+grant, testDecideKey)
		if rec.Code != http.StatusForbidden {
			t.Errorf("approve with grant=%s and decide key: expected 403, got %d", grant, rec.Code)
		}
	}
	if req, _ := m.Get(id); req.Status != Pending {
		t.Errorf("request should still be pending, got %s", req.Status)
	}
	if n := len(gs.List()); n != 0 {
		t.Errorf("expected no grants, got %d", n)
	}
	m.DenyByID(id)
}

func TestAdminHandler_ScopedForbiddenMessage(t *testing.T) {
	m := NewManager("http://localhost:8080", 5*time.Second)
	h := newScopedHandler(m, testAdminKey)

	rec := doRequest(h, http.MethodGet, "/ui/api/grants", testReadKey)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403, got %d", rec.Code)
	}
	body := strings.TrimSpace(rec.Body.String())
	if body == "" || body == "unauthorized" || len(body) > 80 {
		t.Errorf("expected a short forbidden message, got %q", body)
	}

	// Unknown key stays 401 with the existing message.
	rec = doRequest(h, http.MethodGet, "/ui/api/approvals", "not-a-key")
	if rec.Code != http.StatusUnauthorized {
		t.Errorf("unknown key: expected 401, got %d", rec.Code)
	}
	if strings.TrimSpace(rec.Body.String()) != "unauthorized" {
		t.Errorf("unknown key: unexpected body %q", rec.Body.String())
	}
	rec = doRequest(h, http.MethodGet, "/ui/api/approvals", "")
	if rec.Code != http.StatusUnauthorized {
		t.Errorf("missing key: expected 401, got %d", rec.Code)
	}
}

// Keys that are not configured are disabled. An empty bearer value must never
// match them, with or without an admin key.
func TestAdminHandler_EmptyKeysNeverMatch(t *testing.T) {
	m := NewManager("http://localhost:8080", 5*time.Second)

	handlers := map[string]*AdminHandler{
		"nothing configured": NewAdminHandler(m, ""),
		"only read key": func() *AdminHandler {
			h := NewAdminHandler(m, "")
			h.SetReadKey(testReadKey)
			return h
		}(),
		"admin key, empty scoped keys": func() *AdminHandler {
			h := NewAdminHandler(m, testAdminKey)
			h.SetReadKey("")
			h.SetDecideKey("")
			return h
		}(),
	}
	for name, h := range handlers {
		for _, header := range []string{"", "Bearer", "Bearer ", "bearer "} {
			req := httptest.NewRequest(http.MethodGet, "/ui/api/approvals", nil)
			if header != "" {
				req.Header.Set("Authorization", header)
			}
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			if rec.Code != http.StatusUnauthorized {
				t.Errorf("%s, Authorization %q: expected 401, got %d", name, header, rec.Code)
			}
		}
	}
}

// Scoped keys work without an admin key. The web UI itself stays disabled.
func TestUIHandler_ScopedKeysWithoutAdminKey(t *testing.T) {
	m := NewManager("http://localhost:8080", 5*time.Second)
	admin := NewAdminHandler(m, "")
	admin.SetReadKey(testReadKey)
	admin.SetDecideKey(testDecideKey)
	ui := NewUIHandler(admin)

	if rec := doRequest(ui, http.MethodGet, "/ui/api/approvals", testReadKey); rec.Code != http.StatusOK {
		t.Errorf("read key list: expected 200, got %d", rec.Code)
	}
	if rec := doRequest(ui, http.MethodGet, "/ui/api/history", testDecideKey); rec.Code != http.StatusForbidden {
		t.Errorf("decide key history: expected 403, got %d", rec.Code)
	}
	if rec := doRequest(ui, http.MethodGet, "/ui/", ""); rec.Code != http.StatusNotFound {
		t.Errorf("dashboard without admin key: expected 404, got %d", rec.Code)
	}
}

func TestUIHandler_DashboardRefusedForScopedKeys(t *testing.T) {
	m := NewManager("http://localhost:8080", 5*time.Second)
	ui := NewUIHandler(newScopedHandler(m, testAdminKey))

	for _, path := range []string{"/ui/", "/ui", "/ui/other"} {
		for _, key := range []string{testReadKey, testDecideKey} {
			if rec := doRequest(ui, http.MethodGet, path, key); rec.Code != http.StatusForbidden {
				t.Errorf("GET %s with scoped key: expected 403, got %d", path, rec.Code)
			}
		}
	}

	// Unchanged for everyone else: the dashboard page loads without a key
	// (it asks for the admin key in the browser).
	if rec := doRequest(ui, http.MethodGet, "/ui/", ""); rec.Code != http.StatusOK {
		t.Errorf("dashboard without key: expected 200, got %d", rec.Code)
	}
	if rec := doRequest(ui, http.MethodGet, "/ui/", testAdminKey); rec.Code != http.StatusOK {
		t.Errorf("dashboard with admin key: expected 200, got %d", rec.Code)
	}
}

// Each decision is logged with the scope it came through, never the key.
func TestAdminHandler_DecisionLogNamesScope(t *testing.T) {
	var buf bytes.Buffer
	prev := log.Writer()
	log.SetOutput(&buf)
	defer log.SetOutput(prev)

	m := NewManager("http://localhost:8080", 5*time.Second)
	h := newScopedHandler(m, testAdminKey)

	cases := []struct {
		key, action, scope string
	}{
		{testDecideKey, "approve", "decide"},
		{testDecideKey, "deny", "decide"},
		{testAdminKey, "approve", "admin"},
		{testAdminKey, "deny", "admin"},
	}
	for _, tc := range cases {
		buf.Reset()
		id, result := startPending(t, m)
		rec := doRequest(h, http.MethodPost, "/ui/api/approvals/"+id+"/"+tc.action, tc.key)
		if rec.Code != http.StatusOK {
			t.Fatalf("%s with %s key: expected 200, got %d", tc.action, tc.scope, rec.Code)
		}
		<-result
		out := buf.String()
		verb := map[string]string{"approve": "approved", "deny": "denied"}[tc.action]
		if !strings.Contains(out, "Approval "+id+" "+verb+" via "+tc.scope+" key") {
			t.Errorf("%s with %s key: log line missing, got %q", tc.action, tc.scope, out)
		}
		for _, secret := range []string{testAdminKey, testReadKey, testDecideKey} {
			if strings.Contains(out, secret) {
				t.Errorf("log must not contain a key: %q", out)
			}
		}
	}

	// A refused or failed decision is not logged as a decision.
	buf.Reset()
	doRequest(h, http.MethodPost, "/ui/api/approvals/nope/approve", testDecideKey)
	doRequest(h, http.MethodPost, "/ui/api/approvals/nope/deny", testReadKey)
	if strings.Contains(buf.String(), " via ") {
		t.Errorf("unexpected decision log: %q", buf.String())
	}
}

// Scoped keys see pending approvals only. A decided request gets 404, as an
// unknown ID does. The admin key keeps today's behaviour.
func TestAdminHandler_ScopedGetPendingOnly(t *testing.T) {
	m := NewManager("http://localhost:8080", 5*time.Second)
	h := newScopedHandler(m, testAdminKey)

	id, result := startPending(t, m)
	if err := m.DenyByID(id); err != nil {
		t.Fatal(err)
	}
	<-result

	for _, key := range []string{testReadKey, testDecideKey} {
		if rec := doRequest(h, http.MethodGet, "/ui/api/approvals/"+id, key); rec.Code != http.StatusNotFound {
			t.Errorf("decided request with scoped key: expected 404, got %d", rec.Code)
		}
	}
	if rec := doRequest(h, http.MethodGet, "/ui/api/approvals/"+id, testAdminKey); rec.Code != http.StatusOK {
		t.Errorf("decided request with admin key: expected 200, got %d", rec.Code)
	}

	// Timed out: the manager marks it expired.
	short := NewManager("http://localhost:8080", 30*time.Millisecond)
	hs := newScopedHandler(short, testAdminKey)
	id, result = startPending(t, short)
	<-result
	if rec := doRequest(hs, http.MethodGet, "/ui/api/approvals/"+id, testReadKey); rec.Code != http.StatusNotFound {
		t.Errorf("timed out request with read key: expected 404, got %d", rec.Code)
	}

	// The agent disconnected while waiting: the manager marks the request
	// expired, so it does not stay pending.
	id = startDisconnected(t, short)
	if req, _ := short.Get(id); req.Status != Expired {
		t.Fatalf("expected a disconnected request to be marked expired, got %s", req.Status)
	}
	for _, key := range []string{testReadKey, testDecideKey} {
		if rec := doRequest(hs, http.MethodGet, "/ui/api/approvals/"+id, key); rec.Code != http.StatusNotFound {
			t.Errorf("disconnected and expired request with scoped key: expected 404, got %d", rec.Code)
		}
	}
	if rec := doRequest(hs, http.MethodGet, "/ui/api/approvals/"+id, testAdminKey); rec.Code != http.StatusOK {
		t.Errorf("disconnected and expired request with admin key: expected 200, got %d", rec.Code)
	}
}

// startDisconnected creates a pending approval whose agent goes away at once,
// then waits until it is past its expiry. Its status stays pending.
func startDisconnected(t *testing.T, m *Manager) string {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		m.RequestApprovalWithContent(ctx, ApprovalRequest{
			Endpoint: "test-api", Method: "POST", Path: "/gone", AgentID: "agent-1",
		})
		close(done)
	}()
	var id string
	deadline := time.Now().Add(2 * time.Second)
	for id == "" && time.Now().Before(deadline) {
		id, _ = m.GetPending()
		time.Sleep(2 * time.Millisecond)
	}
	if id == "" {
		t.Fatal("pending request was not created")
	}
	cancel()
	<-done
	req, _ := m.Get(id)
	time.Sleep(time.Until(req.ExpiresAt) + 10*time.Millisecond)
	return id
}

// When one value is configured for more than one key (config refuses this at
// startup, but AdminHandler can be used directly), the widest scope wins:
// admin, then decide, then read.
func TestAdminHandler_KeyPrecedence(t *testing.T) {
	m := NewManager("http://localhost:8080", 5*time.Second)
	req := func(key string) *http.Request {
		r := httptest.NewRequest(http.MethodGet, "/ui/api/approvals", nil)
		r.Header.Set("Authorization", "Bearer "+key)
		return r
	}

	h := NewAdminHandler(m, "shared")
	h.SetReadKey("shared")
	h.SetDecideKey("shared")
	if got := h.keyScope(req("shared")); got != ScopeAdmin {
		t.Errorf("admin, decide and read share a value: expected admin, got %v", got)
	}

	h = NewAdminHandler(m, testAdminKey)
	h.SetReadKey("shared")
	h.SetDecideKey("shared")
	if got := h.keyScope(req("shared")); got != ScopeDecide {
		t.Errorf("decide and read share a value: expected decide, got %v", got)
	}

	h = NewAdminHandler(m, "shared")
	h.SetReadKey("shared")
	if got := h.keyScope(req("shared")); got != ScopeAdmin {
		t.Errorf("admin and read share a value: expected admin, got %v", got)
	}
}

// A scoped key cannot learn what happened to a request through approve or
// deny either: every request that is not pending answers like an unknown
// one. The admin key keeps the detailed errors.
func TestAdminHandler_ScopedDecisionErrorsLookAlike(t *testing.T) {
	m := NewManager("http://localhost:8080", 5*time.Second)
	short := NewManager("http://localhost:8080", 30*time.Millisecond)
	h := newScopedHandler(m, testAdminKey)
	hs := newScopedHandler(short, testAdminKey)

	approved, res := startPending(t, m)
	m.ApproveByID(approved)
	<-res
	denied, res := startPending(t, m)
	m.DenyByID(denied)
	<-res
	expired, res := startPending(t, short)
	<-res
	disconnected := startDisconnected(t, short)

	states := []struct {
		name string
		h    *AdminHandler
		id   string
	}{
		{"approved", h, approved},
		{"denied", h, denied},
		{"expired", hs, expired},
		{"disconnected", hs, disconnected},
		{"unknown", h, "0123456789abcdef"},
	}
	for _, action := range []string{"approve", "deny"} {
		var wantBody string
		for i, st := range states {
			rec := doRequest(st.h, http.MethodPost, "/ui/api/approvals/"+st.id+"/"+action, testDecideKey)
			if rec.Code != http.StatusNotFound {
				t.Errorf("%s on %s request with decide key: expected 404, got %d", action, st.name, rec.Code)
			}
			if i == 0 {
				wantBody = rec.Body.String()
			} else if rec.Body.String() != wantBody {
				t.Errorf("%s on %s request: body %q differs from %q", action, st.name, rec.Body.String(), wantBody)
			}
		}
	}

	// Unchanged for the admin key.
	rec := doRequest(h, http.MethodPost, "/ui/api/approvals/"+approved+"/deny", testAdminKey)
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "already approved") {
		t.Errorf("admin key: expected 400 already approved, got %d %q", rec.Code, rec.Body.String())
	}
}

// A decision that fails is not logged as a decision.
func TestAdminHandler_FailedDecisionNotLogged(t *testing.T) {
	var buf bytes.Buffer
	prev := log.Writer()
	log.SetOutput(&buf)
	defer log.SetOutput(prev)

	m := NewManager("http://localhost:8080", 5*time.Second)
	h := newScopedHandler(m, testAdminKey)
	id, res := startPending(t, m)
	m.ApproveByID(id)
	<-res

	buf.Reset()
	for _, key := range []string{testDecideKey, testAdminKey} {
		for _, action := range []string{"approve", "deny"} {
			if rec := doRequest(h, http.MethodPost, "/ui/api/approvals/"+id+"/"+action, key); rec.Code == http.StatusOK {
				t.Errorf("%s on decided request: expected an error, got 200", action)
			}
		}
	}
	if strings.Contains(buf.String(), " via ") {
		t.Errorf("failed decisions must not be logged as decisions: %q", buf.String())
	}
}

// Agent-controlled text is quoted, so it cannot forge a second log line.
func TestAdminHandler_DecisionLogQuotesAgentText(t *testing.T) {
	var buf bytes.Buffer
	prev := log.Writer()
	log.SetOutput(&buf)
	defer log.SetOutput(prev)

	m := NewManager("http://localhost:8080", 5*time.Second)
	h := newScopedHandler(m, testAdminKey)
	result := make(chan bool, 1)
	go func() {
		ok, _ := m.RequestApprovalWithContent(context.Background(), ApprovalRequest{
			Endpoint: "test-api", Method: "POST", AgentID: "agent-1",
			Path: "/x\nApproval ffffffffffffffff approved via admin key",
		})
		result <- ok
	}()
	var id string
	for deadline := time.Now().Add(2 * time.Second); id == "" && time.Now().Before(deadline); {
		id, _ = m.GetPending()
		time.Sleep(2 * time.Millisecond)
	}
	buf.Reset()
	if rec := doRequest(h, http.MethodPost, "/ui/api/approvals/"+id+"/deny", testDecideKey); rec.Code != http.StatusOK {
		t.Fatalf("deny: expected 200, got %d", rec.Code)
	}
	<-result
	if lines := strings.Count(strings.TrimRight(buf.String(), "\n"), "\n") + 1; lines != 1 {
		t.Errorf("expected exactly one log line, got %d: %q", lines, buf.String())
	}
	if !strings.Contains(buf.String(), `\n`) {
		t.Errorf("expected the newline to be escaped: %q", buf.String())
	}
}

// A scoped key must never receive a request that is no longer pending, even
// when the decision lands while the request is being read. The guarantee
// comes from reading the request under one lock; this test can only catch a
// regression by chance, most reliably under "go test -race".
func TestAdminHandler_ScopedGetNeverShowsDecided(t *testing.T) {
	m := NewManager("http://localhost:8080", 5*time.Second)
	h := newScopedHandler(m, testAdminKey)

	for i := 0; i < 500; i++ {
		id, res := startPending(t, m)
		stop := make(chan struct{})
		bad := make(chan string, 4)
		var wg sync.WaitGroup
		for r := 0; r < 4; r++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for {
					select {
					case <-stop:
						return
					default:
					}
					rec := doRequest(h, http.MethodGet, "/ui/api/approvals/"+id, testReadKey)
					if rec.Code == http.StatusOK {
						var v RequestView
						json.Unmarshal(rec.Body.Bytes(), &v)
						if v.Status != "pending" {
							select {
							case bad <- v.Status:
							default:
							}
							return
						}
					}
				}
			}()
		}
		m.DenyByID(id)
		<-res
		close(stop)
		wg.Wait()
		select {
		case st := <-bad:
			t.Fatalf("read key got 200 with status %q", st)
		default:
		}
	}
}

// The list shows pending requests only, for every key, while approved,
// denied, timed out and disconnected requests are still held by the manager.
func TestAdminHandler_ListShowsPendingOnly(t *testing.T) {
	m := NewManager("http://localhost:8080", 300*time.Millisecond)
	h := newScopedHandler(m, testAdminKey)

	approved, res := startPending(t, m)
	m.ApproveByID(approved)
	<-res
	denied, res := startPending(t, m)
	m.DenyByID(denied)
	<-res
	expired, res := startPending(t, m)
	<-res // times out and is marked expired
	disconnected := startDisconnected(t, m)

	// The disconnected request is still marked pending, so find the new one
	// by excluding the IDs we already know.
	known := map[string]bool{approved: true, denied: true, expired: true, disconnected: true}
	go m.RequestApprovalWithContent(context.Background(), ApprovalRequest{
		Endpoint: "test-api", Method: "POST", Path: "/tasks", AgentID: "agent-1",
	})
	var pending string
	for deadline := time.Now().Add(2 * time.Second); pending == "" && time.Now().Before(deadline); {
		m.mu.RLock()
		for id := range m.requests {
			if !known[id] {
				pending = id
			}
		}
		m.mu.RUnlock()
		time.Sleep(time.Millisecond)
	}
	if pending == "" {
		t.Fatal("pending request was not created")
	}
	defer m.DenyByID(pending)

	for _, id := range []string{approved, denied, expired, disconnected} {
		if _, ok := m.Get(id); !ok {
			t.Fatalf("test setup: request %s should still be held by the manager", id)
		}
	}

	for _, key := range []string{testReadKey, testDecideKey, testAdminKey} {
		rec := doRequest(h, http.MethodGet, "/ui/api/approvals", key)
		if rec.Code != http.StatusOK {
			t.Fatalf("list: expected 200, got %d", rec.Code)
		}
		var list struct {
			Approvals []RequestView `json:"approvals"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &list); err != nil {
			t.Fatalf("list: bad JSON: %v", err)
		}
		if len(list.Approvals) != 1 || list.Approvals[0].ID != pending {
			ids := []string{}
			for _, v := range list.Approvals {
				ids = append(ids, v.ID+"="+v.Status)
			}
			t.Errorf("list: expected only %s, got %v", pending, ids)
		}
	}
}
