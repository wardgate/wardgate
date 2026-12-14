package approval

import (
	"context"
	"errors"
	"testing"
	"time"
)

// Without anyone who can decide, an ask must fail at once and leave nothing
// behind that waits for a timeout.
func TestManager_NoApprover(t *testing.T) {
	m := NewManager("http://localhost:8080", time.Minute)
	m.SetCanDecide(false)

	start := time.Now()
	approved, err := m.RequestApprovalWithContent(context.Background(), ApprovalRequest{Endpoint: "api", Method: "POST", Path: "/x", AgentID: "a"})
	if approved || !errors.Is(err, ErrNoApprover) {
		t.Fatalf("approved=%v err=%v, want ErrNoApprover", approved, err)
	}
	if time.Since(start) > time.Second {
		t.Error("must not wait for the timeout")
	}
	if n := len(m.List()); n != 0 {
		t.Errorf("no approval may be created, got %d", n)
	}
	if _, err := m.RequestApproval(context.Background(), "api", "POST", "/x", "a"); !errors.Is(err, ErrNoApprover) {
		t.Errorf("RequestApproval: err=%v, want ErrNoApprover", err)
	}
	if m.CanDecide() {
		t.Error("CanDecide must report false")
	}
}

func TestManager_CanDecideByDefault(t *testing.T) {
	if !NewManager("http://localhost:8080", time.Minute).CanDecide() {
		t.Error("a manager can decide unless told otherwise")
	}
}

// When the agent disconnects while waiting, the request must not stay
// pending: it cannot be decided for anyone any more.
func TestManager_CancelledRequestIsNotPending(t *testing.T) {
	m := NewManager("http://localhost:8080", time.Minute)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		_, err := m.RequestApprovalWithContent(ctx, ApprovalRequest{Endpoint: "api", Method: "POST", Path: "/x", AgentID: "a"})
		done <- err
	}()

	var id string
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if got, ok := m.GetPending(); ok {
			id = got
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if id == "" {
		t.Fatal("pending request was not created")
	}

	cancel()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v, want context.Canceled", err)
	}
	if n := len(m.List()); n != 0 {
		t.Errorf("cancelled request is still listed as pending (%d)", n)
	}
	if n := len(m.pendingViews()); n != 0 {
		t.Errorf("cancelled request is still in the API list (%d)", n)
	}
	req, _ := m.Get(id)
	if req == nil || req.Status != Expired {
		t.Errorf("cancelled request must be marked expired, got %+v", req)
	}
	if err := m.ApproveByID(id); err == nil {
		t.Error("a cancelled request must not be approvable")
	}
}

// A decision that lands at the same moment the agent disconnects must not be
// lost: what the history and the log say has to be what the caller got.
func TestManager_DecisionWinsOverDisconnect(t *testing.T) {
	for i := 0; i < 200; i++ {
		m := NewManager("http://localhost:8080", time.Minute)
		ctx, cancel := context.WithCancel(context.Background())
		type outcome struct {
			approved bool
			err      error
		}
		done := make(chan outcome, 1)
		go func() {
			ok, err := m.RequestApprovalWithContent(ctx, ApprovalRequest{Endpoint: "api", Method: "POST", Path: "/x", AgentID: "a"})
			done <- outcome{ok, err}
		}()
		var id string
		for id == "" {
			id, _ = m.GetPending()
		}
		approveErr := m.ApproveByID(id)
		cancel()
		got := <-done
		if approveErr == nil && (!got.approved || got.err != nil) {
			t.Fatalf("round %d: approval was recorded but the caller got approved=%v err=%v", i, got.approved, got.err)
		}
	}
}
