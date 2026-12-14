package approval

import (
	_ "embed"
	"net/http"
	"strings"
)

// The dashboard is three static files embedded in the binary. Nothing in
// them is inline: the Content-Security-Policy below only allows scripts and
// styles loaded from this origin.

//go:embed ui/index.html
var dashboardHTML string

//go:embed ui/app.css
var appCSS string

//go:embed ui/app.js
var appJS string

// uiCSP is the Content-Security-Policy of every response under /ui/.
const uiCSP = "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'"

// UIHandler serves the approval dashboard web UI.
type UIHandler struct {
	admin *AdminHandler
}

// NewUIHandler creates a new UI handler.
func NewUIHandler(admin *AdminHandler) *UIHandler {
	return &UIHandler{admin: admin}
}

// ServeHTTP serves the web UI and routes API requests. It sets the security
// headers first, so every response under /ui/ carries them: pages, static
// files, API answers and errors.
func (h *UIHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h.setSecurityHeaders(w, r)
	h.serve(w, r)
}

func (h *UIHandler) setSecurityHeaders(w http.ResponseWriter, r *http.Request) {
	hd := w.Header()
	hd.Set("Content-Security-Policy", uiCSP)
	hd.Set("X-Content-Type-Options", "nosniff")
	hd.Set("X-Frame-Options", "DENY")
	hd.Set("Referrer-Policy", "no-referrer")
	hd.Set("Cache-Control", "no-store")
	hd.Set("Cross-Origin-Opener-Policy", "same-origin")
	// Only promise HTTPS when this deployment is known to use it.
	if r.TLS != nil || h.admin.baseURLIsHTTPS() {
		hd.Set("Strict-Transport-Security", "max-age=31536000")
	}
}

func (h *UIHandler) serve(w http.ResponseWriter, r *http.Request) {
	path := r.URL.Path

	// Route API requests to admin handler
	if strings.HasPrefix(path, "/ui/api/") {
		h.admin.ServeHTTP(w, r)
		return
	}

	// Scoped keys may only use their API routes, not the web UI.
	if scope := h.admin.keyScope(r); scope != ScopeNone && scope != ScopeAdmin {
		http.Error(w, "forbidden: key not allowed for this route", http.StatusForbidden)
		return
	}

	// The web UI needs the admin key; without one it is disabled.
	if h.admin.adminKey == "" {
		http.NotFound(w, r)
		return
	}

	switch path {
	case "/ui/", "/ui":
		// The page itself holds no secrets: it shows the login form until
		// the script has a session.
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Write([]byte(dashboardHTML))
	case "/ui/app.css":
		w.Header().Set("Content-Type", "text/css; charset=utf-8")
		w.Write([]byte(appCSS))
	case "/ui/app.js":
		w.Header().Set("Content-Type", "text/javascript; charset=utf-8")
		w.Write([]byte(appJS))
	default:
		http.NotFound(w, r)
	}
}
