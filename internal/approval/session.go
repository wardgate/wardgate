package approval

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/wardgate/wardgate/internal/auth"
	"github.com/wardgate/wardgate/internal/authguard"
)

// The web UI logs in once with the admin key and from then on uses a session
// cookie the page's script cannot read. The key itself never stays in the
// browser.
const (
	sessionCookieName = "wardgate_session"
	sessionCookiePath = "/ui/"
	sessionPath       = "/ui/api/session"
	// A session ends 12 hours after login or after 1 hour without use,
	// whichever comes first.
	sessionMaxAge  = 12 * time.Hour
	sessionMaxIdle = time.Hour
	// maxSessions caps the sessions kept in memory.
	maxSessions = 100
	// uiHeader is sent by the UI script with every request.
	uiHeader = "X-Wardgate-UI"
)

type session struct {
	created  time.Time
	lastUsed time.Time
}

// sessionStore keeps the live sessions in memory. They are lost on restart.
// Sessions are stored under the hash of their id, so a lookup does not
// compare the secret itself.
type sessionStore struct {
	mu       sync.Mutex
	sessions map[[sha256.Size]byte]*session
	now      func() time.Time
}

func newSessionStore() *sessionStore {
	return &sessionStore{
		sessions: make(map[[sha256.Size]byte]*session),
		now:      time.Now,
	}
}

func (s *sessionStore) expired(sess *session, now time.Time) bool {
	return !now.Before(sess.created.Add(sessionMaxAge)) || !now.Before(sess.lastUsed.Add(sessionMaxIdle))
}

// create starts a session and returns its id: 32 random bytes, hex encoded.
func (s *sessionStore) create() (string, error) {
	raw := make([]byte, 32)
	if _, err := io.ReadFull(rand.Reader, raw); err != nil {
		return "", err
	}
	id := hex.EncodeToString(raw)

	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	for k, sess := range s.sessions {
		if s.expired(sess, now) {
			delete(s.sessions, k)
		}
	}
	for len(s.sessions) >= maxSessions {
		var oldestKey [sha256.Size]byte
		var oldest *session
		for k, sess := range s.sessions {
			if oldest == nil || sess.lastUsed.Before(oldest.lastUsed) {
				oldestKey, oldest = k, sess
			}
		}
		delete(s.sessions, oldestKey)
	}
	s.sessions[sha256.Sum256([]byte(id))] = &session{created: now, lastUsed: now}
	return id, nil
}

// valid reports whether id names a live session, and marks it as used.
func (s *sessionStore) valid(id string) bool {
	if id == "" {
		return false
	}
	k := sha256.Sum256([]byte(id))
	s.mu.Lock()
	defer s.mu.Unlock()
	sess, ok := s.sessions[k]
	if !ok {
		return false
	}
	now := s.now()
	if s.expired(sess, now) {
		delete(s.sessions, k)
		return false
	}
	sess.lastUsed = now
	return true
}

func (s *sessionStore) remove(id string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.sessions, sha256.Sum256([]byte(id)))
}

func (s *sessionStore) len() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.sessions)
}

// SetBaseURL sets server.base_url. The UI uses it to know whether it is
// served over HTTPS (behind a TLS-terminating proxy the request itself does
// not say so) and which Origin the browser sends.
func (h *AdminHandler) SetBaseURL(baseURL string) {
	h.baseURL = strings.TrimRight(baseURL, "/")
}

func (h *AdminHandler) baseURLIsHTTPS() bool {
	return strings.HasPrefix(strings.ToLower(h.baseURL), "https://")
}

// hasSession reports whether the request carries the cookie of a live session.
func (h *AdminHandler) hasSession(r *http.Request) bool {
	c, err := r.Cookie(sessionCookieName)
	if err != nil {
		return false
	}
	return h.sessions.valid(c.Value)
}

// cookieSecure decides the Secure attribute. Browsers drop a Secure cookie
// that arrives over plain HTTP, except on loopback addresses, so it is set
// when the request came over TLS, when server.base_url is https, or when the
// host is a loopback address. X-Forwarded-Proto is not consulted: anyone can
// send it.
func (h *AdminHandler) cookieSecure(r *http.Request) bool {
	if r.TLS != nil || h.baseURLIsHTTPS() {
		return true
	}
	return isLoopbackHost(r.Host)
}

func isLoopbackHost(hostport string) bool {
	host := hostport
	if h, _, err := net.SplitHostPort(hostport); err == nil {
		host = h
	}
	host = strings.Trim(host, "[]")
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func (h *AdminHandler) setSessionCookie(w http.ResponseWriter, r *http.Request, value string, maxAge int) {
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    value,
		Path:     sessionCookiePath,
		MaxAge:   maxAge,
		HttpOnly: true,
		Secure:   h.cookieSecure(r),
		SameSite: http.SameSiteStrictMode,
	})
}

// sameOrigin is the second layer behind SameSite=Strict for requests that are
// authenticated by cookie and change something. With an Origin header, it
// must be this server (the request's Host, or server.base_url), and https
// when the deployment is. Without one,
// the request must carry the header the UI script always sends, which a
// cross-site form cannot add.
func (h *AdminHandler) sameOrigin(r *http.Request) bool {
	origin := r.Header.Get("Origin")
	if origin == "" {
		return r.Header.Get(uiHeader) == "1"
	}
	u, err := url.Parse(origin)
	if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
		return false
	}
	// On an HTTPS deployment an http:// page is another origin, even with
	// the right host: someone on the network can serve it.
	if (r.TLS != nil || h.baseURLIsHTTPS()) && u.Scheme != "https" {
		return false
	}
	if strings.EqualFold(u.Host, r.Host) {
		return true
	}
	if h.baseURL != "" {
		if b, err := url.Parse(h.baseURL); err == nil && strings.EqualFold(b.Scheme, u.Scheme) && strings.EqualFold(b.Host, u.Host) {
			return true
		}
	}
	return false
}

// handleSession serves /ui/api/session: POST logs in, DELETE logs out, GET
// says whether the browser has a session. source is the address the request
// is counted against for the limit on wrong keys.
func (h *AdminHandler) handleSession(w http.ResponseWriter, r *http.Request, source string) {
	// Sessions belong to the web UI, which needs the admin key.
	if h.adminKey == "" {
		http.NotFound(w, r)
		return
	}

	switch r.Method {
	case http.MethodGet:
		// No key is presented here, so this never counts as a failed attempt.
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]bool{"authenticated": h.hasSession(r)})

	case http.MethodPost:
		var body struct {
			Key string `json:"key"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 16<<10)).Decode(&body); err != nil {
			http.Error(w, "invalid JSON", http.StatusBadRequest)
			return
		}
		// Compare with every key, in constant time. Only the admin key can
		// log in; the scoped keys keep using the API with a bearer header.
		isAdmin := auth.KeyMatches(body.Key, h.adminKey)
		isScoped := auth.KeyMatches(body.Key, h.decideKey)
		isScoped = auth.KeyMatches(body.Key, h.readKey) || isScoped
		switch {
		case isAdmin:
			id, err := h.sessions.create()
			if err != nil {
				http.Error(w, "could not create session", http.StatusInternalServerError)
				return
			}
			h.guard.Success(authguard.SurfaceAdmin, source)
			h.setSessionCookie(w, r, id, int(sessionMaxAge.Seconds()))
			w.WriteHeader(http.StatusNoContent)
		case isScoped:
			http.Error(w, "forbidden: only the admin key can log in to the web UI", http.StatusForbidden)
		default:
			h.guard.Fail(authguard.SurfaceAdmin, source)
			http.Error(w, "unauthorized", http.StatusUnauthorized)
		}

	case http.MethodDelete:
		if c, err := r.Cookie(sessionCookieName); err == nil {
			if !h.sameOrigin(r) {
				http.Error(w, "forbidden: cross-origin request", http.StatusForbidden)
				return
			}
			h.sessions.remove(c.Value)
		}
		h.setSessionCookie(w, r, "", -1)
		w.WriteHeader(http.StatusNoContent)

	default:
		w.Header().Set("Allow", "GET, POST, DELETE")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}
