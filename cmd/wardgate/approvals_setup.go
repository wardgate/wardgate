package main

import (
	"fmt"
	"net"
	"sort"
	"strings"
	"time"

	"github.com/wardgate/wardgate/internal/approval"
	"github.com/wardgate/wardgate/internal/config"
	"github.com/wardgate/wardgate/internal/notify"
)

// approvalTimeout returns how long an approval waits for a decision:
// notify.timeout, or 5 minutes.
func approvalTimeout(cfg *config.Config) time.Duration {
	if cfg.Notify.Timeout != "" {
		if d, err := time.ParseDuration(cfg.Notify.Timeout); err == nil {
			return d
		}
	}
	return 5 * time.Minute
}

// newApprovalManager creates the one approval manager every handler uses. It
// always exists, with or without a notification channel.
//
// An approval can be decided when the admin key or the approvals decide key
// is set and not empty. A notification channel only tells the owner and the
// read key can only look, so neither counts. When nobody can decide, the
// manager refuses requests for approval at once instead of letting them wait
// for a timeout.
//
// It returns the manager and the names of the notification channels added.
func newApprovalManager(cfg *config.Config, getenv func(string) string) (*approval.Manager, []string) {
	baseURL := cfg.Server.BaseURL
	if baseURL == "" {
		baseURL = "http://localhost" + cfg.Server.Listen
	}
	mgr := approval.NewManager(baseURL, approvalTimeout(cfg))

	canDecide := false
	for _, env := range []string{cfg.Server.AdminKeyEnv, cfg.Server.ApprovalsDecideKeyEnv} {
		if env != "" && getenv(env) != "" {
			canDecide = true
		}
	}
	mgr.SetCanDecide(canDecide)

	var notifiers []string
	if cfg.Notify.Slack != nil && cfg.Notify.Slack.WebhookURL != "" {
		mgr.AddNotifier(notify.NewSlackChannel(cfg.Notify.Slack.WebhookURL))
		notifiers = append(notifiers, "Slack")
	}
	if cfg.Notify.Webhook != nil && cfg.Notify.Webhook.URL != "" {
		mgr.AddNotifier(notify.NewWebhookChannel(cfg.Notify.Webhook.URL, cfg.Notify.Webhook.Headers))
		notifiers = append(notifiers, "Webhook")
	}
	return mgr, notifiers
}

func isAsk(action string) bool {
	return strings.EqualFold(strings.TrimSpace(action), "ask")
}

func filterAsks(f *config.FilterConfig) bool {
	if f == nil || !isAsk(f.Action) {
		return false
	}
	return f.Enabled == nil || *f.Enabled
}

// canAsk lists the endpoints and conclaves that can ask for approval, as
// `endpoint "name"` or `conclave "name"`, sorted. One can ask when it has a
// rule with action ask, a conclave command with action ask or with a command
// rule that asks, an SMTP endpoint with ask_new_recipients, or a filter with
// action ask.
func canAsk(cfg *config.Config) []string {
	var out []string
	for name, ep := range cfg.Endpoints {
		asks := false
		for _, rule := range ep.Rules {
			asks = asks || isAsk(rule.Action)
		}
		if ep.SMTP != nil && ep.SMTP.AskNewRecipients {
			asks = true
		}
		f := ep.Filter
		if f == nil {
			f = cfg.FilterDefaults
		}
		if filterAsks(f) {
			asks = true
		}
		if asks {
			out = append(out, fmt.Sprintf("endpoint %q", name))
		}
	}
	for name, cc := range cfg.Conclaves {
		asks := filterAsks(cc.Filter)
		for _, rule := range cc.Rules {
			asks = asks || isAsk(rule.Action)
		}
		for _, cmd := range cc.Commands {
			asks = asks || isAsk(cmd.Action) || filterAsks(cmd.Filter)
			for _, rule := range cmd.Rules {
				asks = asks || isAsk(rule.Action)
			}
		}
		if asks {
			out = append(out, fmt.Sprintf("conclave %q", name))
		}
	}
	sort.Strings(out)
	return out
}

// uiWithoutHTTPS reports whether the admin UI may be reached over plain HTTP
// from another machine. Then the browser does not accept a Secure cookie, so
// the session cookie is set without that attribute. It is false when
// server.base_url is https (Wardgate is behind a TLS-terminating proxy), and
// when Wardgate only listens on a loopback address and no other public
// address is configured (browsers treat loopback as secure).
func uiWithoutHTTPS(cfg *config.Config) bool {
	base := strings.ToLower(cfg.Server.BaseURL)
	if strings.HasPrefix(base, "https://") {
		return false
	}
	if base != "" {
		return true
	}
	host, _, err := net.SplitHostPort(cfg.Server.Listen)
	if err != nil || host == "" {
		return true
	}
	if strings.EqualFold(host, "localhost") {
		return false
	}
	ip := net.ParseIP(host)
	return ip == nil || !ip.IsLoopback()
}
