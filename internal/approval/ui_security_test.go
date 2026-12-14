package approval

import (
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/wardgate/wardgate/internal/authguard"
)

const wantCSP = "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'"

func newUITestHandler(t *testing.T) (*UIHandler, *AdminHandler, *Manager) {
	t.Helper()
	m := NewManager("http://localhost:8080", 5*time.Second)
	admin := newScopedHandler(m, testAdminKey)
	return NewUIHandler(admin), admin, m
}

type uiReq struct {
	method, path, body string
	bearer             string
	cookie             *http.Cookie
	origin             string
	uiHeader           bool
	host               string
	remote             string
}

func (q uiReq) do(h http.Handler) *httptest.ResponseRecorder {
	req := httptest.NewRequest(q.method, q.path, strings.NewReader(q.body))
	if q.host != "" {
		req.Host = q.host
	}
	if q.remote != "" {
		req.RemoteAddr = q.remote
	}
	if q.bearer != "" {
		req.Header.Set("Authorization", "Bearer "+q.bearer)
	}
	if q.cookie != nil {
		req.AddCookie(q.cookie)
	}
	if q.origin != "" {
		req.Header.Set("Origin", q.origin)
	}
	if q.uiHeader {
		req.Header.Set("X-Wardgate-UI", "1")
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func login(t *testing.T, h http.Handler, key string) *httptest.ResponseRecorder {
	t.Helper()
	return uiReq{method: http.MethodPost, path: "/ui/api/session", body: `{"key":"` + key + `"}`, uiHeader: true}.do(h)
}

func sessionCookie(t *testing.T, rec *httptest.ResponseRecorder) *http.Cookie {
	t.Helper()
	for _, c := range rec.Result().Cookies() {
		if c.Name == "wardgate_session" {
			return c
		}
	}
	t.Fatalf("no wardgate_session cookie in response (status %d)", rec.Code)
	return nil
}

func assertSecurityHeaders(t *testing.T, what string, rec *httptest.ResponseRecorder) {
	t.Helper()
	want := map[string]string{
		"Content-Security-Policy":    wantCSP,
		"X-Content-Type-Options":     "nosniff",
		"X-Frame-Options":            "DENY",
		"Referrer-Policy":            "no-referrer",
		"Cache-Control":              "no-store",
		"Cross-Origin-Opener-Policy": "same-origin",
	}
	for name, value := range want {
		if got := rec.Header().Get(name); got != value {
			t.Errorf("%s: %s = %q, want %q", what, name, got, value)
		}
	}
}

func TestUI_SecurityHeadersOnEveryResponse(t *testing.T) {
	ui, _, _ := newUITestHandler(t)
	cases := []uiReq{
		{method: http.MethodGet, path: "/ui/"},
		{method: http.MethodGet, path: "/ui/app.js"},
		{method: http.MethodGet, path: "/ui/app.css"},
		{method: http.MethodGet, path: "/ui/nope"},
		{method: http.MethodGet, path: "/ui/api/approvals"},                         // 401
		{method: http.MethodGet, path: "/ui/api/approvals", bearer: testAdminKey},   // 200
		{method: http.MethodGet, path: "/ui/api/logs", bearer: testReadKey},         // 403
		{method: http.MethodGet, path: "/ui/api/nope", bearer: testAdminKey},        // 404
		{method: http.MethodPost, path: "/ui/api/session", body: `{"key":"wrong"}`}, // 401
		{method: http.MethodGet, path: "/ui/", bearer: testReadKey},                 // 403
	}
	for _, q := range cases {
		rec := q.do(ui)
		assertSecurityHeaders(t, q.method+" "+q.path, rec)
		if rec.Header().Get("Strict-Transport-Security") != "" {
			t.Errorf("%s %s: HSTS must not be sent over plain HTTP without an https base_url", q.method, q.path)
		}
	}
}

func TestUI_HSTSOnlyWithHTTPS(t *testing.T) {
	ui, admin, _ := newUITestHandler(t)
	admin.SetBaseURL("https://wardgate.example.com")
	rec := uiReq{method: http.MethodGet, path: "/ui/"}.do(ui)
	if got := rec.Header().Get("Strict-Transport-Security"); got != "max-age=31536000" {
		t.Errorf("HSTS with https base_url = %q", got)
	}
}

func TestUI_NoInlineCode(t *testing.T) {
	for name, re := range map[string]*regexp.Regexp{
		"script element with content": regexp.MustCompile(`(?is)<script[^>]*>\s*\S[^<]*</script>`),
		"style element":               regexp.MustCompile(`(?i)<style`),
		"inline event handler":        regexp.MustCompile(`(?i)\son[a-z]+\s*=`),
		"style attribute":             regexp.MustCompile(`(?i)\sstyle\s*=`),
	} {
		if loc := re.FindString(dashboardHTML); loc != "" {
			t.Errorf("dashboard HTML contains a %s: %q", name, loc)
		}
	}
	if !strings.Contains(dashboardHTML, `<script src="/ui/app.js"></script>`) ||
		!strings.Contains(dashboardHTML, `<link rel="stylesheet" href="/ui/app.css">`) {
		t.Error("dashboard must load /ui/app.js and /ui/app.css")
	}

	// HTML built by the script must not carry inline styles or handlers
	// either: the CSP would block them.
	for name, re := range map[string]*regexp.Regexp{
		"inline event handler in generated HTML": regexp.MustCompile(`(?i)[\s'"]on[a-z]+\s*=\s*\\?["']`),
		"style attribute in generated HTML":      regexp.MustCompile(`(?i)\sstyle\s*=\s*\\?["']`),
	} {
		if loc := re.FindString(appJS); loc != "" {
			t.Errorf("app.js contains a %s: %q", name, loc)
		}
	}
}

func TestUI_ScriptKeepsNoKey(t *testing.T) {
	for _, banned := range []string{"localStorage.setItem", "sessionStorage.setItem", "localStorage.getItem", "Authorization", "Bearer"} {
		if strings.Contains(appJS, banned) {
			t.Errorf("app.js must not contain %q", banned)
		}
	}
	for _, wanted := range []string{
		"localStorage.removeItem('wardgate_admin_key')", // cleans up old browsers
		"credentials: 'same-origin'",
		"'X-Wardgate-UI': '1'",
		"escapeHtml",
		"setInterval(loadPending, 3000)",
	} {
		if !strings.Contains(appJS, wanted) {
			t.Errorf("app.js must contain %q", wanted)
		}
	}
}

func TestUI_StaticFiles(t *testing.T) {
	ui, _, _ := newUITestHandler(t)
	for path, ctype := range map[string]string{
		"/ui/app.js":  "text/javascript; charset=utf-8",
		"/ui/app.css": "text/css; charset=utf-8",
	} {
		rec := uiReq{method: http.MethodGet, path: path}.do(ui)
		if rec.Code != http.StatusOK || rec.Header().Get("Content-Type") != ctype || rec.Body.Len() == 0 {
			t.Errorf("GET %s: status %d, type %q, %d bytes", path, rec.Code, rec.Header().Get("Content-Type"), rec.Body.Len())
		}
	}

	// Disabled without an admin key, like the page itself.
	m := NewManager("http://localhost:8080", 5*time.Second)
	disabled := NewUIHandler(newScopedHandler(m, ""))
	if rec := (uiReq{method: http.MethodGet, path: "/ui/app.js"}).do(disabled); rec.Code != http.StatusNotFound {
		t.Errorf("app.js without admin key: expected 404, got %d", rec.Code)
	}
	if rec := login(t, disabled, testDecideKey); rec.Code != http.StatusNotFound {
		t.Errorf("login without admin key configured: expected 404, got %d", rec.Code)
	}
}

func TestUI_Login(t *testing.T) {
	ui, _, _ := newUITestHandler(t)

	rec := login(t, ui, testAdminKey)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("admin key: expected 204, got %d", rec.Code)
	}
	c := sessionCookie(t, rec)
	// httptest requests are for example.com over plain HTTP, so check the
	// attributes that never depend on the transport here.
	if !c.HttpOnly || c.SameSite != http.SameSiteStrictMode || c.Path != "/ui/" || c.Domain != "" {
		t.Errorf("cookie attributes: %+v", c)
	}
	if len(c.Value) < 64 {
		t.Errorf("session id too short: %d characters", len(c.Value))
	}
	if strings.Contains(rec.Header().Get("Set-Cookie"), testAdminKey) || strings.Contains(rec.Body.String(), testAdminKey) {
		t.Error("the key must not come back to the browser")
	}

	for _, key := range []string{testReadKey, testDecideKey} {
		rec := login(t, ui, key)
		if rec.Code != http.StatusForbidden {
			t.Errorf("scoped key: expected 403, got %d", rec.Code)
		}
		if len(rec.Result().Cookies()) != 0 {
			t.Error("scoped key must not get a session")
		}
	}
	if rec := login(t, ui, "wrong-key"); rec.Code != http.StatusUnauthorized || len(rec.Result().Cookies()) != 0 {
		t.Errorf("wrong key: expected 401 and no cookie, got %d", rec.Code)
	}
	if rec := login(t, ui, ""); rec.Code != http.StatusUnauthorized {
		t.Errorf("empty key: expected 401, got %d", rec.Code)
	}
	if rec := (uiReq{method: http.MethodPost, path: "/ui/api/session", body: "not json"}).do(ui); rec.Code != http.StatusBadRequest {
		t.Errorf("bad body: expected 400, got %d", rec.Code)
	}
}

func TestUI_CookieSecureFlag(t *testing.T) {
	tests := []struct {
		name    string
		baseURL string
		host    string
		want    bool
	}{
		{"https base_url", "https://wardgate.example.com", "wardgate.example.com", true},
		{"localhost", "", "localhost:8080", true},
		{"loopback ipv4", "", "127.0.0.1:8080", true},
		{"loopback ipv6", "", "[::1]:8080", true},
		{"plain http on a network name", "http://wardgate.lan:8080", "wardgate.lan:8080", false},
		{"plain http, no base_url", "", "192.168.1.5:8080", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ui, admin, _ := newUITestHandler(t)
			admin.SetBaseURL(tt.baseURL)
			rec := uiReq{method: http.MethodPost, path: "/ui/api/session", body: `{"key":"` + testAdminKey + `"}`, host: tt.host, uiHeader: true}.do(ui)
			if c := sessionCookie(t, rec); c.Secure != tt.want {
				t.Errorf("Secure = %v, want %v", c.Secure, tt.want)
			}
		})
	}
}

func TestUI_SessionCookieAuthenticates(t *testing.T) {
	ui, _, m := newUITestHandler(t)
	c := sessionCookie(t, login(t, ui, testAdminKey))

	// Reading needs nothing but the cookie.
	if rec := (uiReq{method: http.MethodGet, path: "/ui/api/approvals", cookie: c}).do(ui); rec.Code != http.StatusOK {
		t.Fatalf("list with session cookie: expected 200, got %d", rec.Code)
	}
	// The session has the admin scope: logs are admin only.
	if rec := (uiReq{method: http.MethodGet, path: "/ui/api/logs", cookie: c}).do(ui); rec.Code != http.StatusOK {
		t.Errorf("logs with session cookie: expected 200, got %d", rec.Code)
	}

	// Changing something by cookie needs a same-origin Origin or the UI header.
	id, result := startPending(t, m)
	approve := "/ui/api/approvals/" + id + "/approve"
	if rec := (uiReq{method: http.MethodPost, path: approve, cookie: c}).do(ui); rec.Code != http.StatusForbidden {
		t.Errorf("approve without Origin and without the UI header: expected 403, got %d", rec.Code)
	}
	if rec := (uiReq{method: http.MethodPost, path: approve, cookie: c, origin: "https://evil.example"}).do(ui); rec.Code != http.StatusForbidden {
		t.Errorf("approve from another origin: expected 403, got %d", rec.Code)
	}
	if rec := (uiReq{method: http.MethodPost, path: approve, cookie: c, origin: "https://evil.example", uiHeader: true}).do(ui); rec.Code != http.StatusForbidden {
		t.Errorf("another origin with the UI header: expected 403, got %d", rec.Code)
	}
	if rec := (uiReq{method: http.MethodPost, path: approve, cookie: c, origin: "null"}).do(ui); rec.Code != http.StatusForbidden {
		t.Errorf("null origin: expected 403, got %d", rec.Code)
	}
	if _, pending := m.GetPending(); !pending {
		t.Fatal("a refused request must not decide the approval")
	}
	if rec := (uiReq{method: http.MethodPost, path: approve, cookie: c, origin: "http://example.com"}).do(ui); rec.Code != http.StatusOK {
		t.Errorf("approve with same-origin Origin: expected 200, got %d", rec.Code)
	}
	if approved := <-result; !approved {
		t.Error("request was not approved")
	}

	id, result = startPending(t, m)
	if rec := (uiReq{method: http.MethodPost, path: "/ui/api/approvals/" + id + "/deny", cookie: c, uiHeader: true}).do(ui); rec.Code != http.StatusOK {
		t.Errorf("deny with the UI header and no Origin: expected 200, got %d", rec.Code)
	}
	<-result

	// An unknown session id is not a session.
	bogus := &http.Cookie{Name: "wardgate_session", Value: strings.Repeat("ab", 32)}
	if rec := (uiReq{method: http.MethodGet, path: "/ui/api/approvals", cookie: bogus}).do(ui); rec.Code != http.StatusUnauthorized {
		t.Errorf("unknown session: expected 401, got %d", rec.Code)
	}
}

func TestUI_OriginOfBaseURLAccepted(t *testing.T) {
	// Behind a proxy that rewrites Host, the browser's Origin is the public
	// address from server.base_url.
	ui, admin, m := newUITestHandler(t)
	admin.SetBaseURL("https://wardgate.example.com")
	c := sessionCookie(t, login(t, ui, testAdminKey))
	id, result := startPending(t, m)
	rec := uiReq{method: http.MethodPost, path: "/ui/api/approvals/" + id + "/deny", cookie: c, origin: "https://wardgate.example.com", host: "wardgate:8080"}.do(ui)
	if rec.Code != http.StatusOK {
		t.Errorf("expected 200, got %d", rec.Code)
	}
	<-result
}

func TestUI_BearerTakesPrecedenceOverCookie(t *testing.T) {
	ui, _, _ := newUITestHandler(t)
	c := sessionCookie(t, login(t, ui, testAdminKey))

	// A read key with an admin session cookie stays a read key.
	if rec := (uiReq{method: http.MethodGet, path: "/ui/api/logs", cookie: c, bearer: testReadKey}).do(ui); rec.Code != http.StatusForbidden {
		t.Errorf("read key plus cookie on an admin route: expected 403, got %d", rec.Code)
	}
	// A wrong bearer key is refused even with a valid cookie.
	if rec := (uiReq{method: http.MethodGet, path: "/ui/api/approvals", cookie: c, bearer: "wrong"}).do(ui); rec.Code != http.StatusUnauthorized {
		t.Errorf("wrong key plus cookie: expected 401, got %d", rec.Code)
	}
	// Bearer requests need no Origin, as before.
	if rec := (uiReq{method: http.MethodPost, path: "/ui/api/approvals/nope/deny", bearer: testAdminKey}).do(ui); rec.Code != http.StatusNotFound {
		t.Errorf("bearer POST without Origin: expected 404 for an unknown id, got %d", rec.Code)
	}
}

func TestUI_SessionExpiry(t *testing.T) {
	ui, admin, _ := newUITestHandler(t)
	now := time.Date(2026, 1, 1, 9, 0, 0, 0, time.UTC)
	admin.sessions.now = func() time.Time { return now }
	get := func(c *http.Cookie) int {
		return uiReq{method: http.MethodGet, path: "/ui/api/approvals", cookie: c}.do(ui).Code
	}

	// One hour without use ends the session.
	c := sessionCookie(t, login(t, ui, testAdminKey))
	now = now.Add(59 * time.Minute)
	if code := get(c); code != http.StatusOK {
		t.Fatalf("after 59 idle minutes: expected 200, got %d", code)
	}
	now = now.Add(61 * time.Minute)
	if code := get(c); code != http.StatusUnauthorized {
		t.Errorf("after 61 idle minutes: expected 401, got %d", code)
	}

	// Twelve hours after login ends it, however busy it was.
	c = sessionCookie(t, login(t, ui, testAdminKey))
	for i := 0; i < 23; i++ {
		now = now.Add(30 * time.Minute)
		if code := get(c); code != http.StatusOK {
			t.Fatalf("active session after %d half hours: expected 200, got %d", i+1, code)
		}
	}
	now = now.Add(31 * time.Minute)
	if code := get(c); code != http.StatusUnauthorized {
		t.Errorf("12 hours after login: expected 401, got %d", code)
	}
}

func TestUI_Logout(t *testing.T) {
	ui, _, _ := newUITestHandler(t)
	c := sessionCookie(t, login(t, ui, testAdminKey))

	rec := uiReq{method: http.MethodDelete, path: "/ui/api/session", cookie: c, uiHeader: true}.do(ui)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("logout: expected 204, got %d", rec.Code)
	}
	cleared := sessionCookie(t, rec)
	if cleared.MaxAge >= 0 || cleared.Value != "" {
		t.Errorf("logout must clear the cookie, got %+v", cleared)
	}
	// The old cookie value no longer works: the session is gone server side.
	if rec := (uiReq{method: http.MethodGet, path: "/ui/api/approvals", cookie: c}).do(ui); rec.Code != http.StatusUnauthorized {
		t.Errorf("old cookie after logout: expected 401, got %d", rec.Code)
	}
}

func TestUI_SessionStatus(t *testing.T) {
	ui, _, _ := newUITestHandler(t)
	status := func(c *http.Cookie) string {
		rec := uiReq{method: http.MethodGet, path: "/ui/api/session", cookie: c}.do(ui)
		if rec.Code != http.StatusOK {
			t.Fatalf("session status: expected 200, got %d", rec.Code)
		}
		return strings.TrimSpace(rec.Body.String())
	}
	if got := status(nil); got != `{"authenticated":false}` {
		t.Errorf("without a session: %s", got)
	}
	if got := status(sessionCookie(t, login(t, ui, testAdminKey))); got != `{"authenticated":true}` {
		t.Errorf("with a session: %s", got)
	}
}

func TestUI_SessionsAreCapped(t *testing.T) {
	ui, admin, _ := newUITestHandler(t)
	now := time.Date(2026, 1, 1, 9, 0, 0, 0, time.UTC)
	admin.sessions.now = func() time.Time { return now }

	first := sessionCookie(t, login(t, ui, testAdminKey))
	var last *http.Cookie
	for i := 0; i < maxSessions+10; i++ {
		now = now.Add(time.Second)
		last = sessionCookie(t, login(t, ui, testAdminKey))
	}
	if n := admin.sessions.len(); n > maxSessions {
		t.Errorf("%d live sessions, want at most %d", n, maxSessions)
	}
	if rec := (uiReq{method: http.MethodGet, path: "/ui/api/approvals", cookie: first}).do(ui); rec.Code != http.StatusUnauthorized {
		t.Errorf("the oldest session must have been dropped, got %d", rec.Code)
	}
	if rec := (uiReq{method: http.MethodGet, path: "/ui/api/approvals", cookie: last}).do(ui); rec.Code != http.StatusOK {
		t.Errorf("the newest session must work, got %d", rec.Code)
	}

	// Expired sessions are removed on login.
	now = now.Add(13 * time.Hour)
	login(t, ui, testAdminKey)
	if n := admin.sessions.len(); n != 1 {
		t.Errorf("after expiry and one login: %d sessions, want 1", n)
	}
}

// A wrong key at login counts as a failed attempt for the limit on wrong keys.
func TestUI_LoginFailuresAreLimited(t *testing.T) {
	ui, admin, _ := newUITestHandler(t)
	g, err := authguard.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	admin.SetGuard(g)

	wrong := uiReq{method: http.MethodPost, path: "/ui/api/session", body: `{"key":"wrong"}`, remote: "203.0.113.5:1"}
	for i := 0; i < 5; i++ {
		if rec := wrong.do(ui); rec.Code != http.StatusUnauthorized {
			t.Fatalf("attempt %d: expected 401, got %d", i+1, rec.Code)
		}
	}
	right := uiReq{method: http.MethodPost, path: "/ui/api/session", body: `{"key":"` + testAdminKey + `"}`, remote: "203.0.113.5:1"}
	if rec := right.do(ui); rec.Code != http.StatusTooManyRequests {
		t.Errorf("login while blocked: expected 429, got %d", rec.Code)
	}
	// Looking at the session status never counts.
	other := uiReq{method: http.MethodGet, path: "/ui/api/session", remote: "203.0.113.6:1"}
	for i := 0; i < 20; i++ {
		if rec := other.do(ui); rec.Code != http.StatusOK {
			t.Fatalf("session status %d: expected 200, got %d", i, rec.Code)
		}
	}
}

// On an HTTPS deployment an http:// Origin with the right host is another
// origin (a network attacker can serve it) and must not pass.
func TestUI_OriginSchemeMustMatchHTTPS(t *testing.T) {
	ui, admin, m := newUITestHandler(t)
	admin.SetBaseURL("https://wardgate.example.com")
	c := sessionCookie(t, login(t, ui, testAdminKey))
	id, result := startPending(t, m)
	path := "/ui/api/approvals/" + id + "/deny"
	for _, origin := range []string{"http://wardgate.example.com", "http://example.com"} {
		q := uiReq{method: http.MethodPost, path: path, cookie: c, origin: origin, host: strings.TrimPrefix(origin, "http://")}
		if rec := q.do(ui); rec.Code != http.StatusForbidden {
			t.Errorf("origin %s on an https deployment: expected 403, got %d", origin, rec.Code)
		}
	}
	if rec := (uiReq{method: http.MethodPost, path: path, cookie: c, origin: "https://wardgate.example.com", host: "wardgate.example.com"}).do(ui); rec.Code != http.StatusOK {
		t.Errorf("https origin: expected 200, got %d", rec.Code)
	}
	<-result
}
