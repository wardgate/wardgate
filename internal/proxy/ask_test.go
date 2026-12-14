package proxy

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/wardgate/wardgate/internal/approval"
	"github.com/wardgate/wardgate/internal/config"
	"github.com/wardgate/wardgate/internal/policy"
)

func newAskProxy(t *testing.T) (*Proxy, *int) {
	t.Helper()
	hits := 0
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(upstream.Close)
	p := NewWithName("ask-api", config.Endpoint{
		Upstream: upstream.URL,
		Auth:     config.AuthConfig{Type: "bearer", CredentialEnv: "TEST_CRED"},
	}, &mockVault{creds: map[string]string{"TEST_CRED": "x"}},
		policy.New([]config.Rule{{Match: config.Match{Method: "*"}, Action: "ask"}}))
	return p, &hits
}

func assertNoApprover(t *testing.T, rec *httptest.ResponseRecorder, hits int) {
	t.Helper()
	if rec.Code != http.StatusForbidden {
		t.Errorf("expected 403, got %d", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), "approval required but no approver is configured") {
		t.Errorf("unexpected message: %q", rec.Body.String())
	}
	if hits != 0 {
		t.Error("upstream must not be reached")
	}
}

func TestProxy_AskWithoutManager(t *testing.T) {
	p, hits := newAskProxy(t)
	rec := httptest.NewRecorder()
	p.ServeHTTP(rec, asAgent(httptest.NewRequest("POST", "/tasks", nil)))
	assertNoApprover(t, rec, *hits)
}

func TestProxy_AskWithoutApprover(t *testing.T) {
	p, hits := newAskProxy(t)
	mgr := approval.NewManager("http://localhost", time.Minute)
	mgr.SetCanDecide(false)
	p.SetApprovalManager(mgr)

	rec := httptest.NewRecorder()
	p.ServeHTTP(rec, asAgent(httptest.NewRequest("POST", "/tasks", nil)))
	assertNoApprover(t, rec, *hits)
	if n := len(mgr.List()); n != 0 {
		t.Errorf("no approval may be created, got %d", n)
	}
}

// With a manager and no notification channel, an ask waits for a decision and
// the approved request reaches the upstream.
func TestProxy_AskApprovedWithoutNotifier(t *testing.T) {
	p, hits := newAskProxy(t)
	mgr := approval.NewManager("http://localhost", 5*time.Second)
	p.SetApprovalManager(mgr)

	go func() {
		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) {
			if list := mgr.List(); len(list) > 0 {
				mgr.ApproveByID(list[0].ID)
				return
			}
			time.Sleep(5 * time.Millisecond)
		}
	}()

	rec := httptest.NewRecorder()
	p.ServeHTTP(rec, asAgent(httptest.NewRequest("POST", "/tasks", nil)))
	if rec.Code != http.StatusOK || *hits != 1 {
		t.Errorf("expected the approved request to reach the upstream: status %d, hits %d", rec.Code, *hits)
	}
}
