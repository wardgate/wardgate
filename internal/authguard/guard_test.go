package authguard

import (
	"bytes"
	"fmt"
	"log"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

type fakeClock struct{ t time.Time }

func (c *fakeClock) Now() time.Time          { return c.t }
func (c *fakeClock) Advance(d time.Duration) { c.t = c.t.Add(d) }

func newTestGuard(t *testing.T, proxies ...string) (*Guard, *fakeClock) {
	t.Helper()
	g, err := New(proxies)
	if err != nil {
		t.Fatal(err)
	}
	clock := &fakeClock{t: time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)}
	g.SetClock(clock.Now)
	return g, clock
}

func captureLog(t *testing.T) *bytes.Buffer {
	t.Helper()
	var buf bytes.Buffer
	old := log.Writer()
	log.SetOutput(&buf)
	t.Cleanup(func() { log.SetOutput(old) })
	return &buf
}

func TestGuard_BlocksAfterFiveFailures(t *testing.T) {
	g, _ := newTestGuard(t)
	for i := 1; i <= 5; i++ {
		if _, blocked := g.Blocked(SurfaceAdmin, "203.0.113.5"); blocked {
			t.Fatalf("attempt %d: blocked too early", i)
		}
		g.Fail(SurfaceAdmin, "203.0.113.5")
	}
	retry, blocked := g.Blocked(SurfaceAdmin, "203.0.113.5")
	if !blocked {
		t.Fatal("sixth attempt must be blocked")
	}
	if retry != time.Second {
		t.Errorf("first block = %v, want 1s", retry)
	}
}

func TestGuard_BackoffDoublesUpToFifteenMinutes(t *testing.T) {
	g, clock := newTestGuard(t)
	for i := 0; i < 5; i++ {
		g.Fail(SurfaceAgent, "203.0.113.5")
	}
	want := time.Second
	for i := 0; i < 14; i++ {
		retry, blocked := g.Blocked(SurfaceAgent, "203.0.113.5")
		if !blocked || retry != want {
			t.Fatalf("step %d: blocked=%v retry=%v, want %v", i, blocked, retry, want)
		}
		clock.Advance(retry)
		if _, blocked := g.Blocked(SurfaceAgent, "203.0.113.5"); blocked {
			t.Fatalf("step %d: still blocked after the block ended", i)
		}
		g.Fail(SurfaceAgent, "203.0.113.5")
		want *= 2
		if want > 15*time.Minute {
			want = 15 * time.Minute
		}
	}
	if retry, _ := g.Blocked(SurfaceAgent, "203.0.113.5"); retry != 15*time.Minute {
		t.Errorf("block = %v, want the 15m cap", retry)
	}
}

func TestGuard_SurfacesAndSourcesAreSeparate(t *testing.T) {
	g, _ := newTestGuard(t)
	for i := 0; i < 6; i++ {
		g.Fail(SurfaceAgent, "203.0.113.5")
	}
	if _, blocked := g.Blocked(SurfaceAgent, "203.0.113.5"); !blocked {
		t.Fatal("agent surface must be blocked")
	}
	if _, blocked := g.Blocked(SurfaceAdmin, "203.0.113.5"); blocked {
		t.Error("failures on the agent surface must not block the admin surface")
	}
	if _, blocked := g.Blocked(SurfaceConclave, "203.0.113.5"); blocked {
		t.Error("failures on the agent surface must not block the conclave surface")
	}
	if _, blocked := g.Blocked(SurfaceAgent, "203.0.113.6"); blocked {
		t.Error("another source must not be blocked")
	}
}

func TestGuard_SuccessClearsCounter(t *testing.T) {
	g, _ := newTestGuard(t)
	for i := 0; i < 4; i++ {
		g.Fail(SurfaceAdmin, "203.0.113.5")
	}
	g.Success(SurfaceAdmin, "203.0.113.5")
	for i := 0; i < 4; i++ {
		g.Fail(SurfaceAdmin, "203.0.113.5")
	}
	if _, blocked := g.Blocked(SurfaceAdmin, "203.0.113.5"); blocked {
		t.Error("a success must clear earlier failures")
	}
}

func TestGuard_FailuresOutsideWindowDoNotCount(t *testing.T) {
	g, clock := newTestGuard(t)
	for i := 0; i < 4; i++ {
		g.Fail(SurfaceAdmin, "203.0.113.5")
	}
	clock.Advance(61 * time.Second)
	g.Fail(SurfaceAdmin, "203.0.113.5")
	if _, blocked := g.Blocked(SurfaceAdmin, "203.0.113.5"); blocked {
		t.Error("four old failures and one new one must not block")
	}
}

func TestGuard_EntriesExpire(t *testing.T) {
	g, clock := newTestGuard(t)
	for i := 0; i < 6; i++ {
		g.Fail(SurfaceAdmin, "203.0.113.5")
	}
	g.Fail(SurfaceAdmin, "203.0.113.9")
	if n := g.Len(); n != 2 {
		t.Fatalf("entries = %d, want 2", n)
	}
	clock.Advance(10 * time.Minute)
	g.Fail(SurfaceAdmin, "203.0.113.77")
	if n := g.Len(); n != 1 {
		t.Errorf("entries after expiry = %d, want 1", n)
	}
}

func TestGuard_TableIsCapped(t *testing.T) {
	g, clock := newTestGuard(t)
	g.SetMaxEntries(100)
	for i := 0; i < 250; i++ {
		g.Fail(SurfaceAgent, fmt.Sprintf("198.51.%d.%d", i/250, i%250))
		clock.Advance(time.Millisecond)
	}
	if n := g.Len(); n > 100 {
		t.Errorf("entries = %d, want at most 100", n)
	}
	// The oldest were dropped first: the newest is still counted.
	for i := 0; i < 4; i++ {
		g.Fail(SurfaceAgent, "198.51.0.249")
	}
	if _, blocked := g.Blocked(SurfaceAgent, "198.51.0.249"); !blocked {
		t.Error("the newest entry must have been kept")
	}
}

func TestGuard_LogLines(t *testing.T) {
	buf := captureLog(t)
	g, clock := newTestGuard(t)
	for i := 0; i < 5; i++ {
		g.Fail(SurfaceAdmin, "203.0.113.5")
	}
	lines := strings.Split(strings.TrimSpace(buf.String()), "\n")
	if len(lines) != 5 {
		t.Fatalf("want one line per refused attempt, got %d:\n%s", len(lines), buf.String())
	}
	if !strings.Contains(lines[0], "auth: refused admin key from 203.0.113.5 (1 failures)") {
		t.Errorf("first line = %q", lines[0])
	}
	if !strings.Contains(lines[4], "auth: refused admin key from 203.0.113.5 (5 failures, blocked for 1s)") {
		t.Errorf("fifth line = %q", lines[4])
	}

	// A flood while blocked writes nothing until the block has ended.
	buf.Reset()
	for i := 0; i < 50; i++ {
		g.Blocked(SurfaceAdmin, "203.0.113.5")
	}
	if buf.Len() != 0 {
		t.Errorf("requests while blocked must not be logged one by one:\n%s", buf.String())
	}
	clock.Advance(2 * time.Second)
	g.Blocked(SurfaceAdmin, "203.0.113.5")
	if !strings.Contains(buf.String(), "auth: 203.0.113.5 sent 50 requests on admin while blocked") {
		t.Errorf("want one summary line, got:\n%s", buf.String())
	}
}

func TestGuard_NilGuardAllowsEverything(t *testing.T) {
	var g *Guard
	g.Fail(SurfaceAdmin, "x")
	g.Success(SurfaceAdmin, "x")
	if _, blocked := g.Blocked(SurfaceAdmin, "x"); blocked {
		t.Error("nil guard must not block")
	}
	req := httptest.NewRequest("GET", "/", nil)
	req.RemoteAddr = "203.0.113.5:999"
	if got := g.Source(req); got != "203.0.113.5" {
		t.Errorf("source = %q", got)
	}
}

func TestGuard_Source(t *testing.T) {
	tests := []struct {
		name    string
		proxies []string
		remote  string
		xff     []string
		want    string
	}{
		{"plain ipv4", nil, "203.0.113.5:4711", nil, "203.0.113.5"},
		{"ipv6 grouped by /64", nil, "[2001:db8:1:2:aaaa:bbbb:cccc:dddd]:4711", nil, "2001:db8:1:2::/64"},
		{"header ignored without trusted proxies", nil, "203.0.113.5:4711", []string{"198.51.100.1"}, "203.0.113.5"},
		{"header ignored from untrusted source", []string{"10.0.0.0/8"}, "203.0.113.5:4711", []string{"198.51.100.1"}, "203.0.113.5"},
		{"forwarded address from trusted proxy", []string{"10.0.0.0/8"}, "10.0.0.2:4711", []string{"198.51.100.1"}, "198.51.100.1"},
		{"rightmost untrusted address", []string{"10.0.0.0/8"}, "10.0.0.2:4711", []string{"1.2.3.4, 198.51.100.1, 10.0.0.9"}, "198.51.100.1"},
		{"several header lines", []string{"10.0.0.0/8"}, "10.0.0.2:4711", []string{"1.2.3.4", "198.51.100.7"}, "198.51.100.7"},
		{"spoofed leftmost entry is not used", []string{"10.0.0.0/8"}, "10.0.0.2:4711", []string{"6.6.6.6, 198.51.100.1"}, "198.51.100.1"},
		{"only proxies in header", []string{"10.0.0.0/8"}, "10.0.0.2:4711", []string{"10.0.0.9"}, "10.0.0.2"},
		{"garbage in header", []string{"10.0.0.0/8"}, "10.0.0.2:4711", []string{"1.2.3.4, not-an-ip"}, "10.0.0.2"},
		{"trusted proxy without header", []string{"10.0.0.0/8"}, "10.0.0.2:4711", nil, "10.0.0.2"},
		{"forwarded address with a port", []string{"10.0.0.0/8"}, "10.0.0.2:4711", []string{"198.51.100.1:5678"}, "198.51.100.1"},
		{"forwarded ipv6 with a port", []string{"10.0.0.0/8"}, "10.0.0.2:4711", []string{"[2001:db8:9:9::1]:5678"}, "2001:db8:9:9::/64"},
		{"bare ip as trusted proxy", []string{"127.0.0.1"}, "127.0.0.1:4711", []string{"198.51.100.1"}, "198.51.100.1"},
		{"forwarded ipv6 grouped", []string{"::1/128"}, "[::1]:4711", []string{"2001:db8:9:9::1"}, "2001:db8:9:9::/64"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			g, _ := newTestGuard(t, tt.proxies...)
			req := httptest.NewRequest("GET", "/", nil)
			req.RemoteAddr = tt.remote
			for _, v := range tt.xff {
				req.Header.Add("X-Forwarded-For", v)
			}
			if got := g.Source(req); got != tt.want {
				t.Errorf("source = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestNew_RefusesBadProxyRange(t *testing.T) {
	if _, err := New([]string{"not-a-range"}); err == nil {
		t.Error("expected an error for an invalid range")
	}
}
