package imap

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/wardgate/wardgate/internal/approval"
	"github.com/wardgate/wardgate/internal/config"
	"github.com/wardgate/wardgate/internal/policy"
)

// countingPool records whether the handler reached the mail server.
type countingPool struct {
	gets int
}

func (p *countingPool) Get(ctx context.Context, endpoint string, cfg ConnectionConfig) (Connection, error) {
	p.gets++
	return &mockConn{}, nil
}

func (p *countingPool) Put(endpoint string, conn Connection) {}

func newAskHandler() (*Handler, *countingPool) {
	pool := &countingPool{}
	engine := policy.New([]config.Rule{{Match: config.Match{Method: "*"}, Action: "ask"}})
	return NewHandler(pool, engine, HandlerConfig{EndpointName: "imap-test"}), pool
}

// An ask decision must never execute without approval.
func TestHandler_AskWithoutManager(t *testing.T) {
	handler, pool := newAskHandler()
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, asAgent(httptest.NewRequest("GET", "/folders", nil)))

	if rec.Code != http.StatusForbidden {
		t.Errorf("expected 403, got %d", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), "approval required but no approver is configured") {
		t.Errorf("unexpected message: %q", rec.Body.String())
	}
	if pool.gets != 0 {
		t.Error("the request was executed without approval")
	}
}

func TestHandler_AskWithoutApprover(t *testing.T) {
	handler, pool := newAskHandler()
	mgr := approval.NewManager("http://localhost", time.Minute)
	mgr.SetCanDecide(false)
	handler.SetApprovalManager(mgr)

	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, asAgent(httptest.NewRequest("GET", "/folders", nil)))
	if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "no approver is configured") {
		t.Errorf("expected 403 no approver, got %d %q", rec.Code, rec.Body.String())
	}
	if pool.gets != 0 || len(mgr.List()) != 0 {
		t.Error("nothing may be executed or left pending")
	}
}

func decideWhenPending(mgr *approval.Manager, approve bool, seen chan<- *approval.Request) {
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if list := mgr.List(); len(list) > 0 {
			seen <- list[0]
			if approve {
				mgr.ApproveByID(list[0].ID)
			} else {
				mgr.DenyByID(list[0].ID)
			}
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	seen <- nil
}

func TestHandler_AskDenied(t *testing.T) {
	handler, pool := newAskHandler()
	mgr := approval.NewManager("http://localhost", 5*time.Second)
	handler.SetApprovalManager(mgr)
	seen := make(chan *approval.Request, 1)
	go decideWhenPending(mgr, false, seen)

	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, asAgent(httptest.NewRequest("GET", "/folders", nil)))
	if rec.Code != http.StatusForbidden {
		t.Errorf("expected 403, got %d", rec.Code)
	}
	if pool.gets != 0 {
		t.Error("a denied request was executed")
	}
	if p := <-seen; p == nil {
		t.Error("no approval was created")
	}
}

func TestHandler_AskApproved(t *testing.T) {
	handler, pool := newAskHandler()
	mgr := approval.NewManager("http://localhost", 5*time.Second)
	handler.SetApprovalManager(mgr)
	seen := make(chan *approval.Request, 1)
	go decideWhenPending(mgr, true, seen)

	req := httptest.NewRequest("GET", "/folders", nil)
	req.Header.Set("X-Agent-ID", "mail-agent")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, asAgent(req))
	if rec.Code != http.StatusOK {
		t.Errorf("expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	if pool.gets != 1 {
		t.Errorf("approved request must be executed once, got %d", pool.gets)
	}
	p := <-seen
	if p == nil {
		t.Fatal("no approval was created")
	}
	if p.Endpoint != "imap-test" || p.Method != "GET" || p.Path != "/folders" || p.AgentID != "mail-agent" {
		t.Errorf("approval = %+v", p)
	}
}
