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
		// A key of only whitespace cannot be sent in an HTTP header.
		if env != "" && strings.TrimSpace(getenv(env)) != "" {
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

func filterEnabled(f *config.FilterConfig) bool {
	return f != nil && (f.Enabled == nil || *f.Enabled)
}

// canAsk lists the endpoints and conclaves that can ask for approval, as
// `endpoint "name"` or `conclave "name"`, sorted. One can ask when it has a
// rule with action ask, a conclave command with action ask or with a command
// rule that asks, or when it is an SMTP endpoint with ask_new_recipients or
// with a sensitive-data filter: on SMTP any filter match asks for approval,
// whatever the filter action. Filters on other endpoint kinds never ask.
func canAsk(cfg *config.Config) []string {
	var out []string
	for name, ep := range cfg.Endpoints {
		asks := false
		for _, rule := range ep.Rules {
			asks = asks || isAsk(rule.Action)
		}
		if strings.EqualFold(ep.Adapter, "smtp") {
			if ep.SMTP != nil && ep.SMTP.AskNewRecipients {
				asks = true
			}
			f := ep.Filter
			if f == nil {
				f = cfg.FilterDefaults
			}
			asks = asks || filterEnabled(f)
		}
		if asks {
			out = append(out, fmt.Sprintf("endpoint %q", name))
		}
	}
	for name, cc := range cfg.Conclaves {
		asks := false
		for _, rule := range cc.Rules {
			asks = asks || isAsk(rule.Action)
		}
		for _, cmd := range cc.Commands {
			asks = asks || isAsk(cmd.Action)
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

// proxyWithoutTrustedProxies reports a setup that looks like it is behind a
// reverse proxy (server.base_url is https, and Wardgate itself only serves
// plain HTTP) while server.trusted_proxies is empty. Every client then
// shares the proxy's address for the limit on wrong keys, so one client that
// keeps sending wrong keys gets everyone blocked on that surface.
func proxyWithoutTrustedProxies(cfg *config.Config) bool {
	return strings.HasPrefix(strings.ToLower(cfg.Server.BaseURL), "https://") && len(cfg.Server.TrustedProxies) == 0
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
