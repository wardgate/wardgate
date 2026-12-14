package approval

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/wardgate/wardgate/internal/audit"
	"github.com/wardgate/wardgate/internal/auth"
	"github.com/wardgate/wardgate/internal/authguard"
	"github.com/wardgate/wardgate/internal/grants"
)

// RequestView is the JSON representation of a Request for the admin API.
// It omits the Token field for security.
type RequestView struct {
	ID          string            `json:"id"`
	Endpoint    string            `json:"endpoint"`
	Method      string            `json:"method"`
	Path        string            `json:"path"`
	AgentID     string            `json:"agent_id,omitempty"`
	Status      string            `json:"status"`
	CreatedAt   time.Time         `json:"created_at"`
	ExpiresAt   time.Time         `json:"expires_at"`
	RespondedAt *time.Time        `json:"responded_at,omitempty"`
	ContentType string            `json:"content_type,omitempty"`
	Summary     string            `json:"summary,omitempty"`
	Body        string            `json:"body,omitempty"`
	Headers     map[string]string `json:"headers,omitempty"`
}

// toView converts a Request to a RequestView.
func toView(r *Request) RequestView {
	v := RequestView{
		ID:          r.ID,
		Endpoint:    r.Endpoint,
		Method:      r.Method,
		Path:        r.Path,
		AgentID:     r.AgentID,
		Status:      r.Status.String(),
		CreatedAt:   r.CreatedAt,
		ExpiresAt:   r.ExpiresAt,
		ContentType: r.ContentType,
		Summary:     r.Summary,
		Body:        r.Body,
		Headers:     r.Headers,
	}
	if !r.RespondedAt.IsZero() {
		v.RespondedAt = &r.RespondedAt
	}
	return v
}

// KeyScope says what a key may do on the admin API.
type KeyScope int

const (
	// ScopeNone means the key is unknown.
	ScopeNone KeyScope = iota
	// ScopeRead may list pending approvals and get one approval.
	ScopeRead
	// ScopeDecide may do what ScopeRead may, plus approve or deny one
	// pending approval (without creating a grant).
	ScopeDecide
	// ScopeAdmin may use every route. It is the admin key.
	ScopeAdmin
)

func (s KeyScope) String() string {
	switch s {
	case ScopeRead:
		return "read"
	case ScopeDecide:
		return "decide"
	case ScopeAdmin:
		return "admin"
	default:
		return "none"
	}
}

type scopeCtxKey struct{}

// scopeOf returns the scope of the key that authenticated the request.
func scopeOf(r *http.Request) KeyScope {
	if s, ok := r.Context().Value(scopeCtxKey{}).(KeyScope); ok {
		return s
	}
	return ScopeNone
}

// logDecision records who decided an approval: the scope of the key, never
// the key itself.
func logDecision(req *Request, id, verb string, scope KeyScope, grant string) {
	details := ""
	if req != nil {
		details = fmt.Sprintf(" (agent %q, endpoint %q, %s %q)", req.AgentID, req.Endpoint, req.Method, req.Path)
	}
	if grant != "" {
		details += fmt.Sprintf(" with grant %q", grant)
	}
	log.Printf("Approval %s %s via %s key%s", id, verb, scope, details)
}

// adminRoute is one route of the admin API. The admin key may use every
// route. A scoped key may use a route only if its scope is listed in scopes,
// so a route added without a scope decision is refused for scoped keys.
type adminRoute struct {
	name   string
	method string
	match  func(path string) bool
	handle func(h *AdminHandler, w http.ResponseWriter, r *http.Request)
	scopes []KeyScope
}

func pathIs(p string) func(string) bool {
	return func(path string) bool { return path == p }
}

func pathUnder(prefix, suffix string) func(string) bool {
	return func(path string) bool {
		return strings.HasPrefix(path, prefix) && strings.HasSuffix(path, suffix)
	}
}

// adminRoutes is matched in order: the first route that matches wins.
var adminRoutes = []adminRoute{
	{"approvals.list", http.MethodGet, pathIs("/ui/api/approvals"), (*AdminHandler).handleList, []KeyScope{ScopeRead, ScopeDecide}},
	{"history", http.MethodGet, pathIs("/ui/api/history"), (*AdminHandler).handleHistory, nil},
	{"logs", http.MethodGet, pathIs("/ui/api/logs"), (*AdminHandler).handleLogs, nil},
	{"logs.filters", http.MethodGet, pathIs("/ui/api/logs/filters"), (*AdminHandler).handleLogsFilters, nil},
	{"approvals.approve", http.MethodPost, pathUnder("/ui/api/approvals/", "/approve"), (*AdminHandler).handleApprove, []KeyScope{ScopeDecide}},
	{"approvals.deny", http.MethodPost, pathUnder("/ui/api/approvals/", "/deny"), (*AdminHandler).handleDeny, []KeyScope{ScopeDecide}},
	{"approvals.get", http.MethodGet, pathUnder("/ui/api/approvals/", ""), (*AdminHandler).handleGet, []KeyScope{ScopeRead, ScopeDecide}},
	{"grants.list", http.MethodGet, pathIs("/ui/api/grants"), (*AdminHandler).handleGrantsList, nil},
	{"grants.add", http.MethodPost, pathIs("/ui/api/grants"), (*AdminHandler).handleGrantsAdd, nil},
	{"grants.revoke", http.MethodDelete, pathUnder("/ui/api/grants/", ""), (*AdminHandler).handleGrantsRevoke, nil},
}

// findAdminRoute returns the route for a method and path, or nil.
func findAdminRoute(method, path string) *adminRoute {
	for i := range adminRoutes {
		if adminRoutes[i].method == method && adminRoutes[i].match(path) {
			return &adminRoutes[i]
		}
	}
	return nil
}

func (rt *adminRoute) allows(scope KeyScope) bool {
	if scope == ScopeAdmin {
		return true
	}
	for _, s := range rt.scopes {
		if s == scope {
			return true
		}
	}
	return false
}

// AdminHandler provides the admin API for managing approvals.
type AdminHandler struct {
	manager    *Manager
	adminKey   string
	readKey    string
	decideKey  string
	logStore   *audit.Store
	grantStore *grants.Store
	guard      *authguard.Guard // limits wrong keys per source (nil = no limit)
	sessions   *sessionStore    // web UI sessions (cookie authentication)
	baseURL    string           // server.base_url, see SetBaseURL
}

// SetGuard sets the guard that limits attempts with wrong keys.
func (h *AdminHandler) SetGuard(g *authguard.Guard) {
	h.guard = g
}

// SetGrantStore sets the grant store for creating grants on approval.
func (h *AdminHandler) SetGrantStore(s *grants.Store) {
	h.grantStore = s
}

// NewAdminHandler creates a new admin handler. An empty adminKey disables
// the admin key; scoped keys set with SetReadKey or SetDecideKey still work.
func NewAdminHandler(manager *Manager, adminKey string) *AdminHandler {
	return &AdminHandler{
		manager:  manager,
		adminKey: adminKey,
		sessions: newSessionStore(),
	}
}

// SetReadKey sets the key that may only list and get pending approvals.
// An empty key disables it.
func (h *AdminHandler) SetReadKey(key string) {
	h.readKey = key
}

// SetDecideKey sets the key that may list, get, approve and deny single
// pending approvals. An empty key disables it.
func (h *AdminHandler) SetDecideKey(key string) {
	h.decideKey = key
}

// SetLogStore sets the log store for the logs API.
func (h *AdminHandler) SetLogStore(store *audit.Store) {
	h.logStore = store
}

// ServeHTTP handles admin API requests.
func (h *AdminHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	// A source that keeps sending wrong keys is refused before any key is
	// looked at.
	source := h.guard.Source(r)
	if retry, blocked := h.guard.Blocked(authguard.SurfaceAdmin, source); blocked {
		authguard.Refuse(w, retry)
		return
	}

	// Login, logout and session status of the web UI.
	if r.URL.Path == sessionPath {
		h.handleSession(w, r, source)
		return
	}

	// A bearer key works exactly as before and takes precedence. Without an
	// Authorization header, a session cookie of the web UI gives the admin
	// scope.
	scope := h.keyScope(r)
	if scope == ScopeNone && r.Header.Get("Authorization") == "" && h.adminKey != "" && h.hasSession(r) {
		// Cookies are sent by the browser on its own, so a request that
		// changes something must also show that it comes from the UI.
		if r.Method != http.MethodGet && r.Method != http.MethodHead && !h.sameOrigin(r) {
			http.Error(w, "forbidden: cross-origin request", http.StatusForbidden)
			return
		}
		scope = ScopeAdmin
	}
	if scope == ScopeNone {
		h.guard.Fail(authguard.SurfaceAdmin, source)
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	h.guard.Success(authguard.SurfaceAdmin, source)

	rt := findAdminRoute(r.Method, r.URL.Path)
	if scope != ScopeAdmin && (rt == nil || !rt.allows(scope)) {
		http.Error(w, "forbidden: key not allowed for this route", http.StatusForbidden)
		return
	}
	if rt == nil {
		http.NotFound(w, r)
		return
	}

	// Approving with ?grant= also creates a standing grant, which only the
	// admin key may do.
	if rt.name == "approvals.approve" && scope != ScopeAdmin && r.URL.Query().Get("grant") != "" {
		http.Error(w, "forbidden: key may not create grants", http.StatusForbidden)
		return
	}

	rt.handle(h, w, r.WithContext(context.WithValue(r.Context(), scopeCtxKey{}, scope)))
}

// keyScope returns the scope of the bearer key in the request, or ScopeNone.
// Keys are compared in constant time, and an empty (unset) key never matches.
func (h *AdminHandler) keyScope(r *http.Request) KeyScope {
	header := r.Header.Get("Authorization")
	if header == "" {
		return ScopeNone
	}

	// Expect "Bearer <key>"
	parts := strings.SplitN(header, " ", 2)
	if len(parts) != 2 || parts[0] != "Bearer" || parts[1] == "" {
		return ScopeNone
	}

	// Check every configured key so the time taken does not depend on which
	// one matched.
	scope := ScopeNone
	for _, k := range []struct {
		key   string
		scope KeyScope
	}{
		{h.adminKey, ScopeAdmin},
		{h.decideKey, ScopeDecide},
		{h.readKey, ScopeRead},
	} {
		if auth.KeyMatches(parts[1], k.key) && scope == ScopeNone {
			scope = k.scope
		}
	}
	return scope
}

func (h *AdminHandler) handleList(w http.ResponseWriter, r *http.Request) {
	views := h.manager.pendingViews()

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]interface{}{
		"approvals": views,
	})
}

func (h *AdminHandler) handleHistory(w http.ResponseWriter, r *http.Request) {
	history := h.manager.History(100)

	views := make([]RequestView, len(history))
	for i, req := range history {
		views[i] = toView(req)
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]interface{}{
		"history": views,
	})
}

func (h *AdminHandler) handleGet(w http.ResponseWriter, r *http.Request) {
	// Extract ID from /ui/api/approvals/{id}
	path := r.URL.Path
	id := strings.TrimPrefix(path, "/ui/api/approvals/")

	// Scoped keys see pending approvals only, like the list. A decided or
	// expired request looks the same as an unknown one.
	view, ok := h.manager.view(id, scopeOf(r) != ScopeAdmin)
	if !ok {
		http.NotFound(w, r)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(view)
}

func (h *AdminHandler) handleApprove(w http.ResponseWriter, r *http.Request) {
	// Extract ID from /ui/api/approvals/{id}/approve
	path := r.URL.Path
	id := strings.TrimPrefix(path, "/ui/api/approvals/")
	id = strings.TrimSuffix(id, "/approve")

	// Capture the request before approving (it may be removed after approval)
	approvalReq, _ := h.manager.Get(id)

	if err := h.manager.ApproveByID(id); err != nil {
		decisionError(w, r, err)
		return
	}

	// Handle grant creation if requested
	grantParam := r.URL.Query().Get("grant")
	if grantParam != "" && h.grantStore != nil && approvalReq != nil {
		if err := h.createGrant(grantParam, approvalReq); err != nil {
			logDecision(approvalReq, id, "approved", scopeOf(r), "")
			// Grant creation failed, but approval succeeded -- log and continue
			w.Header().Set("Content-Type", "application/json")
			json.NewEncoder(w).Encode(map[string]string{
				"status":      "approved",
				"grant_error": err.Error(),
			})
			return
		}
		logDecision(approvalReq, id, "approved", scopeOf(r), grantParam)
	} else {
		logDecision(approvalReq, id, "approved", scopeOf(r), "")
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]string{
		"status": "approved",
	})
}

// decisionError answers a failed approve or deny. Scoped keys get the same
// 404 for every request that cannot be decided, so they cannot tell decided,
// expired and unknown requests apart. The admin key keeps the details.
func decisionError(w http.ResponseWriter, r *http.Request, err error) {
	if scopeOf(r) != ScopeAdmin || strings.Contains(err.Error(), "not found") {
		http.NotFound(w, r)
		return
	}
	http.Error(w, err.Error(), http.StatusBadRequest)
}

func (h *AdminHandler) createGrant(grantParam string, req *Request) error {
	var expiresAt *time.Time

	switch grantParam {
	case "always":
		// permanent, nil expiry
	default:
		// Parse as duration
		d, err := time.ParseDuration(grantParam)
		if err != nil {
			return fmt.Errorf("invalid grant duration %q: %w", grantParam, err)
		}
		exp := time.Now().Add(d)
		expiresAt = &exp
	}

	g := grants.Grant{
		AgentID:   req.AgentID,
		Scope:     req.Endpoint,
		Action:    "allow",
		Reason:    fmt.Sprintf("approved via UI (grant=%s)", grantParam),
		ExpiresAt: expiresAt,
	}

	// Set match fields based on scope type
	if strings.HasPrefix(req.Endpoint, "conclave:") {
		g.Match = grants.GrantMatch{Command: req.Path}
	} else {
		g.Match = grants.GrantMatch{Method: req.Method, Path: req.Path}
	}

	h.grantStore.Add(g)
	return nil
}

func (h *AdminHandler) handleDeny(w http.ResponseWriter, r *http.Request) {
	// Extract ID from /ui/api/approvals/{id}/deny
	path := r.URL.Path
	id := strings.TrimPrefix(path, "/ui/api/approvals/")
	id = strings.TrimSuffix(id, "/deny")

	denyReq, _ := h.manager.Get(id)

	if err := h.manager.DenyByID(id); err != nil {
		decisionError(w, r, err)
		return
	}

	logDecision(denyReq, id, "denied", scopeOf(r), "")

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]string{
		"status": "denied",
	})
}

func (h *AdminHandler) handleLogs(w http.ResponseWriter, r *http.Request) {
	query := r.URL.Query()

	params := audit.QueryParams{
		Endpoint: query.Get("endpoint"),
		AgentID:  query.Get("agent"),
		Decision: query.Get("decision"),
		Method:   query.Get("method"),
		Limit:    50,
	}

	if limitStr := query.Get("limit"); limitStr != "" {
		if limit, err := strconv.Atoi(limitStr); err == nil && limit > 0 {
			params.Limit = limit
		}
	}

	if beforeStr := query.Get("before"); beforeStr != "" {
		if before, err := time.Parse(time.RFC3339, beforeStr); err == nil {
			params.Before = before
		}
	}

	var logs []audit.StoredEntry
	if h.logStore != nil {
		logs = h.logStore.Query(params)
	} else {
		logs = []audit.StoredEntry{}
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]interface{}{
		"logs": logs,
	})
}

func (h *AdminHandler) handleGrantsList(w http.ResponseWriter, r *http.Request) {
	if h.grantStore == nil {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]interface{}{"grants": []interface{}{}})
		return
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]interface{}{
		"grants": h.grantStore.List(),
	})
}

func (h *AdminHandler) handleGrantsAdd(w http.ResponseWriter, r *http.Request) {
	if h.grantStore == nil {
		http.Error(w, "grants not configured", http.StatusServiceUnavailable)
		return
	}

	var g grants.Grant
	if err := json.NewDecoder(r.Body).Decode(&g); err != nil {
		http.Error(w, "invalid JSON: "+err.Error(), http.StatusBadRequest)
		return
	}

	added := h.grantStore.Add(g)
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(added)
}

func (h *AdminHandler) handleGrantsRevoke(w http.ResponseWriter, r *http.Request) {
	if h.grantStore == nil {
		http.Error(w, "grants not configured", http.StatusServiceUnavailable)
		return
	}

	id := strings.TrimPrefix(r.URL.Path, "/ui/api/grants/")
	if err := h.grantStore.Revoke(id); err != nil {
		http.NotFound(w, r)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]string{"status": "revoked"})
}

func (h *AdminHandler) handleLogsFilters(w http.ResponseWriter, r *http.Request) {
	var endpoints, agents []string

	if h.logStore != nil {
		endpoints = h.logStore.GetEndpoints()
		agents = h.logStore.GetAgents()
	} else {
		endpoints = []string{}
		agents = []string{}
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]interface{}{
		"endpoints": endpoints,
		"agents":    agents,
		"decisions": []string{"allow", "deny", "rate_limited", "error"},
	})
}
