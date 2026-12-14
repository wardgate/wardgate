package main

import (
	"reflect"
	"testing"
	"time"

	"github.com/wardgate/wardgate/internal/config"
)

func TestNewApprovalManager_WhoCanDecide(t *testing.T) {
	env := map[string]string{
		"ADMIN_KEY":  "admin-value",
		"DECIDE_KEY": "decide-value",
		"READ_KEY":   "read-value",
		"EMPTY_KEY":  "",
	}
	getenv := func(k string) string { return env[k] }
	notify := config.NotifyConfig{Webhook: &config.WebhookNotifyConfig{URL: "http://localhost/hook"}}

	tests := []struct {
		name      string
		cfg       config.Config
		canDecide bool
		notifiers int
	}{
		{"nothing", config.Config{}, false, 0},
		{"notify only", config.Config{Notify: notify}, false, 1},
		{"admin key only", config.Config{Server: config.ServerConfig{AdminKeyEnv: "ADMIN_KEY"}}, true, 0},
		{"decide key only", config.Config{Server: config.ServerConfig{ApprovalsDecideKeyEnv: "DECIDE_KEY"}}, true, 0},
		{"read key only", config.Config{Server: config.ServerConfig{ApprovalsReadKeyEnv: "READ_KEY"}}, false, 0},
		{"admin key set but empty", config.Config{Server: config.ServerConfig{AdminKeyEnv: "EMPTY_KEY"}}, false, 0},
		{"decide key set but empty", config.Config{Server: config.ServerConfig{ApprovalsDecideKeyEnv: "EMPTY_KEY"}}, false, 0},
		{"notify and admin key", config.Config{Notify: notify, Server: config.ServerConfig{AdminKeyEnv: "ADMIN_KEY"}}, true, 1},
		{"slack and decide key", config.Config{
			Notify: config.NotifyConfig{Slack: &config.SlackNotifyConfig{WebhookURL: "http://localhost/slack"}},
			Server: config.ServerConfig{ApprovalsDecideKeyEnv: "DECIDE_KEY"},
		}, true, 1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tt.cfg.Server.Listen = ":8080"
			mgr, notifiers := newApprovalManager(&tt.cfg, getenv)
			if mgr == nil {
				t.Fatal("the approval manager must always exist")
			}
			if mgr.CanDecide() != tt.canDecide {
				t.Errorf("CanDecide = %v, want %v", mgr.CanDecide(), tt.canDecide)
			}
			if len(notifiers) != tt.notifiers {
				t.Errorf("notifiers = %v, want %d", notifiers, tt.notifiers)
			}
		})
	}
}

func TestApprovalTimeout(t *testing.T) {
	if d := approvalTimeout(&config.Config{}); d != 5*time.Minute {
		t.Errorf("default = %v, want 5m", d)
	}
	if d := approvalTimeout(&config.Config{Notify: config.NotifyConfig{Timeout: "90s"}}); d != 90*time.Second {
		t.Errorf("notify.timeout = %v, want 90s", d)
	}
	if d := approvalTimeout(&config.Config{Notify: config.NotifyConfig{Timeout: "nonsense"}}); d != 5*time.Minute {
		t.Errorf("unparsable timeout = %v, want the 5m default", d)
	}
}

func TestCanAsk(t *testing.T) {
	cfg := &config.Config{
		Endpoints: map[string]config.Endpoint{
			"plain":     {Rules: []config.Rule{{Action: "allow"}, {Action: "deny"}}},
			"ask-rule":  {Rules: []config.Rule{{Action: "allow"}, {Action: "ask"}}},
			"smtp-new":  {Adapter: "smtp", SMTP: &config.SMTPConfig{AskNewRecipients: true}},
			"smtp-none": {Adapter: "smtp", SMTP: &config.SMTPConfig{}},
			"filter":    {Filter: &config.FilterConfig{Action: "ask"}},
			"redact":    {Filter: &config.FilterConfig{Action: "redact"}},
		},
		Conclaves: map[string]config.ConclaveConfig{
			"cc-plain": {Rules: []config.Rule{{Action: "allow"}}},
			"cc-rule":  {Rules: []config.Rule{{Action: "ask"}}},
			"cc-cmd":   {Commands: map[string]config.CommandDef{"x": {Action: "ask"}}},
			"cc-cmdrule": {Commands: map[string]config.CommandDef{"x": {
				Rules: []config.CommandRule{{Action: "allow"}, {Action: "ask"}},
			}}},
			"cc-filter": {Filter: &config.FilterConfig{Action: "ask"}},
		},
	}
	want := []string{
		`conclave "cc-cmd"`, `conclave "cc-cmdrule"`, `conclave "cc-filter"`, `conclave "cc-rule"`,
		`endpoint "ask-rule"`, `endpoint "filter"`, `endpoint "smtp-new"`,
	}
	if got := canAsk(cfg); !reflect.DeepEqual(got, want) {
		t.Errorf("canAsk = %v\nwant     %v", got, want)
	}

	// A global filter default with action ask applies to endpoints without
	// their own filter.
	cfg = &config.Config{
		FilterDefaults: &config.FilterConfig{Action: "ask"},
		Endpoints: map[string]config.Endpoint{
			"inherits": {},
			"own":      {Filter: &config.FilterConfig{Action: "block"}},
		},
	}
	if got := canAsk(cfg); !reflect.DeepEqual(got, []string{`endpoint "inherits"`}) {
		t.Errorf("canAsk with filter defaults = %v", got)
	}
}

func TestUIWithoutHTTPS(t *testing.T) {
	tests := []struct {
		baseURL, listen string
		want            bool
	}{
		{"https://wardgate.example.com", ":8080", false},
		{"HTTPS://wardgate.example.com", ":8080", false},
		{"", "127.0.0.1:8080", false},
		{"", "localhost:8080", false},
		{"", "[::1]:8080", false},
		{"", ":8080", true},
		{"", "0.0.0.0:8080", true},
		{"http://wardgate.lan:8080", ":8080", true},
		{"http://wardgate.lan:8080", "127.0.0.1:8080", true},
		{"http://localhost:8080", ":8080", true},
	}
	for _, tt := range tests {
		cfg := &config.Config{Server: config.ServerConfig{BaseURL: tt.baseURL, Listen: tt.listen}}
		if got := uiWithoutHTTPS(cfg); got != tt.want {
			t.Errorf("base_url %q, listen %q: got %v, want %v", tt.baseURL, tt.listen, got, tt.want)
		}
	}
}
