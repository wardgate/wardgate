package e2e

import (
	"bufio"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/wardgate/wardgate/internal/approval"
	"github.com/wardgate/wardgate/internal/config"
)

// rawGet sends a GET with the Authorization header written byte for byte, so
// the test sees what Wardgate's HTTP server does with the value (the Go
// client would trim it before sending).
func rawGet(t *testing.T, srv *httptest.Server, path, authValue string) int {
	t.Helper()
	conn, err := net.Dial("tcp", strings.TrimPrefix(srv.URL, "http://"))
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(5 * time.Second))
	fmt.Fprintf(conn, "GET %s HTTP/1.1\r\nHost: wardgate\r\nAuthorization: %s\r\nConnection: close\r\n\r\n", path, authValue)
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatalf("read response: %v", err)
	}
	resp.Body.Close()
	return resp.StatusCode
}

// TestApprovalsKeys_TrailingWhitespaceAttack_E2E covers a scoped key that
// differs from the admin key or an agent key only by trailing whitespace.
// HTTP strips that whitespace from the header, so the holder of such a
// "decide" key would authenticate as the admin (or the agent). Wardgate must
// refuse such a configuration at startup.
func TestApprovalsKeys_TrailingWhitespaceAttack_E2E(t *testing.T) {
	adminKey := "admin-" + randomHexKey(t, 16)
	agentKey := "agent-" + randomHexKey(t, 16)

	// --- 1. Why the startup check matters: HTTP trims the presented key ---
	m := approval.NewManager("http://localhost", time.Minute)
	h := approval.NewAdminHandler(m, adminKey)
	h.SetDecideKey(adminKey + " ")
	srv := httptest.NewServer(approval.NewUIHandler(h))
	defer srv.Close()

	if code := rawGet(t, srv, "/ui/api/grants", "Bearer "+adminKey+" "); code != http.StatusOK {
		t.Fatalf("expected the trimmed value to authenticate as admin (200), got %d; if HTTP no longer trims, revisit this test", code)
	}

	// --- 2. Wardgate refuses these configurations at startup ---
	cases := []struct {
		name string
		env  map[string]string
		cfg  config.Config
	}{
		{
			name: "decide key is admin key plus a trailing space",
			env:  map[string]string{"E2E_ADMIN_KEY": adminKey, "E2E_DECIDE_KEY": adminKey + " "},
			cfg: config.Config{Server: config.ServerConfig{
				AdminKeyEnv: "E2E_ADMIN_KEY", ApprovalsDecideKeyEnv: "E2E_DECIDE_KEY",
			}},
		},
		{
			name: "read key is agent key plus a trailing tab",
			env:  map[string]string{"E2E_AGENT_KEY": agentKey, "E2E_READ_KEY": agentKey + "\t"},
			cfg: config.Config{
				Server: config.ServerConfig{ApprovalsReadKeyEnv: "E2E_READ_KEY"},
				Agents: []config.AgentConfig{{ID: "agent-a", KeyEnv: "E2E_AGENT_KEY"}},
			},
		},
		{
			name: "agent key is admin key plus trailing whitespace, no scoped keys",
			env:  map[string]string{"E2E_ADMIN_KEY": adminKey, "E2E_AGENT_KEY": adminKey + " \t"},
			cfg: config.Config{
				Server: config.ServerConfig{AdminKeyEnv: "E2E_ADMIN_KEY"},
				Agents: []config.AgentConfig{{ID: "agent-a", KeyEnv: "E2E_AGENT_KEY"}},
			},
		},
		{
			name: "two agents with the same key",
			env:  map[string]string{"E2E_AGENT_KEY": agentKey, "E2E_AGENT_KEY_2": agentKey},
			cfg: config.Config{Agents: []config.AgentConfig{
				{ID: "agent-a", KeyEnv: "E2E_AGENT_KEY"}, {ID: "agent-b", KeyEnv: "E2E_AGENT_KEY_2"},
			}},
		},
		{
			name: "decide key read from a file with a trailing newline",
			env:  map[string]string{"E2E_ADMIN_KEY": adminKey, "E2E_DECIDE_KEY": "decide-" + agentKey + "\n"},
			cfg: config.Config{Server: config.ServerConfig{
				AdminKeyEnv: "E2E_ADMIN_KEY", ApprovalsDecideKeyEnv: "E2E_DECIDE_KEY",
			}},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			for k, v := range tc.env {
				t.Setenv(k, v)
			}
			err := tc.cfg.ValidateEnv()
			if err == nil {
				t.Fatal("expected startup to be refused")
			}
			if strings.Contains(err.Error(), adminKey) || strings.Contains(err.Error(), agentKey) {
				t.Errorf("error must not contain a key value: %v", err)
			}
		})
	}
}
