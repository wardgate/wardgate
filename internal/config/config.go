package config

import (
	"fmt"
	"io"
	"log"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
	"unicode"

	"github.com/wardgate/wardgate/internal/authguard"
	"gopkg.in/yaml.v3"
)

// PresetInfo describes an available API preset for easy configuration.
type PresetInfo struct {
	Name         string       // e.g., "todoist"
	Description  string       // Human-readable description
	Upstream     string       // Default upstream URL
	DocsURL      string       // Link to API documentation (optional)
	AuthType     string       // Default auth type (e.g., "bearer")
	Adapter      string       // Adapter type (e.g., "imap", "smtp") - empty means http
	Capabilities []Capability // Available capabilities for this preset
}

// Capability defines a named, user-friendly permission that maps to rules.
type Capability struct {
	Name        string // e.g., "create_issues"
	Description string // Human-readable description, e.g., "Create new issues"
	Rules       []Rule // Rules to apply when this capability is enabled
}

// LoadPresetsFromDir loads all presets from a directory.
// This can be used to get available presets for documentation or CLI tools.
func LoadPresetsFromDir(dir string) ([]PresetInfo, error) {
	presets, err := loadExternalPresets(dir)
	if err != nil {
		return nil, err
	}
	result := make([]PresetInfo, 0, len(presets))
	for _, p := range presets {
		result = append(result, p)
	}
	return result, nil
}

// loadExternalPresets loads preset files from a directory.
func loadExternalPresets(dir string) (map[string]PresetInfo, error) {
	presets := make(map[string]PresetInfo)

	if dir == "" {
		return presets, nil
	}

	// Check if directory exists
	info, err := os.Stat(dir)
	if os.IsNotExist(err) {
		// Directory doesn't exist - not an error, just return empty
		return presets, nil
	}
	if err != nil {
		return nil, fmt.Errorf("checking presets_dir: %w", err)
	}
	if !info.IsDir() {
		return nil, fmt.Errorf("presets_dir %q is not a directory", dir)
	}

	// Read all YAML files in directory
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, fmt.Errorf("reading presets_dir: %w", err)
	}

	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		name := entry.Name()
		if !strings.HasSuffix(name, ".yaml") && !strings.HasSuffix(name, ".yml") {
			continue
		}

		path := filepath.Join(dir, name)
		preset, err := loadPresetFile(path)
		if err != nil {
			return nil, fmt.Errorf("loading preset %s: %w", path, err)
		}

		presets[preset.Name] = preset
	}

	return presets, nil
}

// loadPresetFile loads a single preset from a YAML file.
func loadPresetFile(path string) (PresetInfo, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return PresetInfo{}, err
	}

	var def CustomPresetDef
	if err := yaml.Unmarshal(data, &def); err != nil {
		return PresetInfo{}, fmt.Errorf("parsing yaml: %w", err)
	}

	// Use filename (without extension) as name if not specified
	if def.Name == "" {
		base := filepath.Base(path)
		def.Name = strings.TrimSuffix(strings.TrimSuffix(base, ".yaml"), ".yml")
	}

	return customPresetDefToPresetInfo(def), nil
}

// customPresetDefToPresetInfo converts a CustomPresetDef to PresetInfo.
func customPresetDefToPresetInfo(def CustomPresetDef) PresetInfo {
	caps := make([]Capability, len(def.Capabilities))
	for i, capDef := range def.Capabilities {
		caps[i] = Capability{
			Name:        capDef.Name,
			Description: capDef.Description,
			Rules:       capDef.Rules,
		}
	}

	return PresetInfo{
		Name:         def.Name,
		Description:  def.Description,
		Upstream:     def.Upstream,
		DocsURL:      def.DocsURL,
		AuthType:     def.AuthType,
		Adapter:      def.Adapter,
		Capabilities: caps,
	}
}

// buildPresetRegistry creates a merged preset registry with correct priority.
// Priority: inline custom > external files (presets_dir)
func (c *Config) buildPresetRegistry() (map[string]PresetInfo, error) {
	registry := make(map[string]PresetInfo)

	// Load external presets from presets_dir
	external, err := loadExternalPresets(c.PresetsDir)
	if err != nil {
		return nil, err
	}
	for name, preset := range external {
		registry[name] = preset
	}

	// Apply inline custom presets (highest priority, override external)
	for name, def := range c.CustomPresets {
		if def.Name == "" {
			def.Name = name
		}
		registry[name] = customPresetDefToPresetInfo(def)
	}

	return registry, nil
}

// ToolsConfig defines top-level tool call gating configuration.
// Deserialized from the "tools:" key and injected as an exec endpoint internally.
type ToolsConfig struct {
	Rules []Rule `yaml:"rules"`
}

// CommandArg defines a named argument for a command template.
type CommandArg struct {
	Name         string   `yaml:"name"`
	Description  string   `yaml:"description,omitempty"`
	Type         string   `yaml:"type,omitempty"`          // "path" enables path validation
	AllowedPaths []string `yaml:"allowed_paths,omitempty"` // glob patterns (requires type: path)
}

// CommandRule defines a policy rule for a command template.
// Match keys are arg names, values are glob patterns.
type CommandRule struct {
	Match   map[string]string `yaml:"match"`
	Action  string            `yaml:"action"`
	Message string            `yaml:"message,omitempty"`
}

// CommandDef defines a pre-made command template for a conclave.
// Agents invoke it by name, supplying only the argument values.
type CommandDef struct {
	Description string        `yaml:"description,omitempty"`
	Template    string        `yaml:"template"`
	Args        []CommandArg  `yaml:"args,omitempty"`
	Action      string        `yaml:"action,omitempty"` // allow (default), ask, deny
	Rules       []CommandRule `yaml:"rules,omitempty"`  // per-arg policy rules (first match wins, default deny)
	Filter      *FilterConfig `yaml:"filter,omitempty"` // output filter override (nil = inherit conclave)
}

// ConclaveConfig defines a remote execution conclave.
type ConclaveConfig struct {
	Description    string                `yaml:"description,omitempty"`
	KeyEnv         string                `yaml:"key_env"`
	Agents         []string              `yaml:"agents,omitempty"`
	Cwd            string                `yaml:"cwd,omitempty"`
	MaxInputBytes  int64                 `yaml:"max_input_bytes,omitempty"`
	MaxOutputBytes int64                 `yaml:"max_output_bytes,omitempty"`
	AllowRedirects bool                  `yaml:"allow_redirects,omitempty"`
	Rules          []Rule                `yaml:"rules,omitempty"`
	Commands       map[string]CommandDef `yaml:"commands,omitempty"`
	Filter         *FilterConfig         `yaml:"filter,omitempty"` // Default output filter for all commands
}

// Config is the root configuration structure.
type Config struct {
	Server         ServerConfig               `yaml:"server"`
	Agents         []AgentConfig              `yaml:"agents"`
	Endpoints      map[string]Endpoint        `yaml:"endpoints"`
	Conclaves      map[string]ConclaveConfig  `yaml:"conclaves,omitempty"` // Remote execution conclaves
	Tools          *ToolsConfig               `yaml:"tools,omitempty"`     // Top-level tool call gating
	Notify         NotifyConfig               `yaml:"notify,omitempty"`
	PresetsDir     string                     `yaml:"presets_dir,omitempty"`     // Directory containing custom preset YAML files
	CustomPresets  map[string]CustomPresetDef `yaml:"custom_presets,omitempty"`  // Inline custom preset definitions
	FilterDefaults *FilterConfig              `yaml:"filter_defaults,omitempty"` // Default filter settings for all endpoints
}

// CustomPresetDef defines a user-created preset in YAML.
type CustomPresetDef struct {
	Name         string          `yaml:"name,omitempty"` // Optional, can use map key
	Description  string          `yaml:"description"`
	Upstream     string          `yaml:"upstream"`
	DocsURL      string          `yaml:"docs_url,omitempty"` // Link to API documentation (optional)
	AuthType     string          `yaml:"auth_type"`
	Adapter      string          `yaml:"adapter,omitempty"` // "imap", "smtp", or empty for http
	Capabilities []CapabilityDef `yaml:"capabilities,omitempty"`
	DefaultRules []Rule          `yaml:"default_rules,omitempty"` // Fallback rules when no capabilities are specified
}

// CapabilityDef defines a capability in a custom preset.
type CapabilityDef struct {
	Name        string `yaml:"name"`
	Description string `yaml:"description"`
	Rules       []Rule `yaml:"rules"`
}

// JWTConfig defines JWT-based agent authentication.
// When configured, agents can authenticate with a signed JWT instead of a static key.
// The JWT "sub" claim is used as the agent ID.
type JWTConfig struct {
	Secret    string `yaml:"secret,omitempty"`     // HMAC secret (inline, for dev)
	SecretEnv string `yaml:"secret_env,omitempty"` // Env var holding HMAC secret
	Issuer    string `yaml:"issuer,omitempty"`     // Expected "iss" claim (optional)
	Audience  string `yaml:"audience,omitempty"`   // Expected "aud" claim (optional)
}

// SealConfig defines sealed credential decryption settings.
type SealConfig struct {
	KeyEnv         string   `yaml:"key_env"`
	CacheSize      int      `yaml:"cache_size,omitempty"`      // LRU cache capacity (default: 1000)
	AllowedHeaders []string `yaml:"allowed_headers,omitempty"` // Whitelist of headers that can be sealed
}

// ServerConfig holds server settings.
type ServerConfig struct {
	Listen      string        `yaml:"listen"`
	BaseURL     string        `yaml:"base_url,omitempty"`      // Base URL for links in notifications
	AdminKeyEnv string        `yaml:"admin_key_env,omitempty"` // Env var for admin key (for web UI/CLI)
	GrantsFile  string        `yaml:"grants_file,omitempty"`   // Path to grants file (default: grants.json)
	Logging     LoggingConfig `yaml:"logging,omitempty"`       // Logging dashboard configuration
	JWT         *JWTConfig    `yaml:"jwt,omitempty"`           // JWT agent authentication (optional)
	Seal        *SealConfig   `yaml:"seal,omitempty"`          // Sealed credential decryption (optional)

	// Scoped keys for the approvals API under /ui/api/ (optional).
	ApprovalsReadKeyEnv   string `yaml:"approvals_read_key_env,omitempty"`   // Env var for a key that may only list and view pending approvals
	ApprovalsDecideKeyEnv string `yaml:"approvals_decide_key_env,omitempty"` // Env var for a key that may also approve or deny single requests

	// TrustedProxies lists the CIDR ranges (or single IPs) of reverse proxies
	// in front of Wardgate. Only from these addresses is X-Forwarded-For used
	// to find the client address for the limit on wrong keys.
	TrustedProxies []string `yaml:"trusted_proxies,omitempty"`
}

// LoggingConfig holds logging dashboard settings.
type LoggingConfig struct {
	MaxEntries  int  `yaml:"max_entries,omitempty"`  // Max entries to store (default: 1000)
	StoreBodies bool `yaml:"store_bodies,omitempty"` // Store request bodies (default: false)
}

// NotifyConfig holds notification settings.
type NotifyConfig struct {
	Webhook *WebhookNotifyConfig `yaml:"webhook,omitempty"`
	Slack   *SlackNotifyConfig   `yaml:"slack,omitempty"`
	Timeout string               `yaml:"timeout,omitempty"` // Approval timeout (e.g., "5m")
}

// WebhookNotifyConfig configures a generic webhook notifier.
type WebhookNotifyConfig struct {
	URL     string            `yaml:"url"`
	Headers map[string]string `yaml:"headers,omitempty"`
}

// SlackNotifyConfig configures Slack notifications.
type SlackNotifyConfig struct {
	WebhookURL string `yaml:"webhook_url"`
}

// AgentConfig defines an agent that can access the gateway.
type AgentConfig struct {
	ID     string `yaml:"id"`
	KeyEnv string `yaml:"key_env"`
}

// Endpoint defines a proxied service.
type Endpoint struct {
	Preset           string            `yaml:"preset,omitempty"`      // Preset name (e.g., "todoist", "github")
	Description      string            `yaml:"description,omitempty"` // User-friendly description for discovery API
	Agents           []string          `yaml:"agents,omitempty"`      // Restrict to specific agents (empty = all)
	Adapter          string            `yaml:"adapter,omitempty"`     // "http" (default), "imap", or "smtp"
	Upstream         string            `yaml:"upstream,omitempty"`
	AllowedUpstreams []string          `yaml:"allowed_upstreams,omitempty"` // Glob patterns for dynamic upstream targets
	Timeout          string            `yaml:"timeout,omitempty"`           // Upstream request timeout (e.g., "10m" for SSE streams)
	DocsURL          string            `yaml:"docs_url,omitempty"`          // Link to API documentation (optional, overrides preset)
	Auth             AuthConfig        `yaml:"auth"`
	Capabilities     map[string]string `yaml:"capabilities,omitempty"` // Named capabilities with actions (e.g., "create_issues": "allow")
	Rules            []Rule            `yaml:"rules,omitempty"`
	IMAP             *IMAPConfig       `yaml:"imap,omitempty"`   // IMAP-specific settings
	SMTP             *SMTPConfig       `yaml:"smtp,omitempty"`   // SMTP-specific settings
	SSH              *SSHConfig        `yaml:"ssh,omitempty"`    // SSH-specific settings
	Filter           *FilterConfig     `yaml:"filter,omitempty"` // Sensitive data filtering settings
}

// FilterConfig holds sensitive data filtering settings.
type FilterConfig struct {
	Enabled        *bool                 `yaml:"enabled,omitempty"`         // Enable/disable filtering (default: true)
	Patterns       []string              `yaml:"patterns,omitempty"`        // Built-in pattern names to use
	CustomPatterns []CustomPatternConfig `yaml:"custom_patterns,omitempty"` // User-defined patterns
	Action         string                `yaml:"action,omitempty"`          // redact, block, ask, log (default: block)
	Replacement    string                `yaml:"replacement,omitempty"`     // Replacement text for redact action
	SSEMode        string                `yaml:"sse_mode,omitempty"`        // SSE handling: "filter" (default) or "passthrough"
}

// CustomPatternConfig defines a user-created pattern.
type CustomPatternConfig struct {
	Name        string `yaml:"name"`
	Pattern     string `yaml:"pattern"` // Regex pattern
	Description string `yaml:"description,omitempty"`
}

// IMAPConfig holds IMAP-specific settings.
type IMAPConfig struct {
	TLS                bool `yaml:"tls"`
	InsecureSkipVerify bool `yaml:"insecure_skip_verify,omitempty"` // Skip TLS cert verification (for ProtonBridge)
	MaxConns           int  `yaml:"max_conns,omitempty"`            // Max connections per endpoint
	IdleTimeoutSecs    int  `yaml:"idle_timeout_secs,omitempty"`    // Idle connection timeout
}

// SSHConfig holds SSH-specific settings.
type SSHConfig struct {
	Host               string `yaml:"host"`
	Port               int    `yaml:"port,omitempty"`
	Username           string `yaml:"username"`
	KnownHost          string `yaml:"known_host,omitempty"`
	KnownHostsFile     string `yaml:"known_hosts_file,omitempty"`
	InsecureSkipVerify bool   `yaml:"insecure_skip_verify,omitempty"`
	MaxSessions        int    `yaml:"max_sessions,omitempty"`
	TimeoutSecs        int    `yaml:"timeout_secs,omitempty"`
}

// SMTPConfig holds SMTP-specific settings.
type SMTPConfig struct {
	TLS                bool     `yaml:"tls"`                            // Use implicit TLS (port 465)
	StartTLS           bool     `yaml:"starttls,omitempty"`             // Use STARTTLS (port 587)
	InsecureSkipVerify bool     `yaml:"insecure_skip_verify,omitempty"` // Skip TLS cert verification (for self-signed)
	From               string   `yaml:"from,omitempty"`                 // Default from address
	AllowedRecipients  []string `yaml:"allowed_recipients,omitempty"`   // Allowlist of recipients (email or @domain)
	KnownRecipients    []string `yaml:"known_recipients,omitempty"`     // Known recipients that don't need approval
	AskNewRecipients   bool     `yaml:"ask_new_recipients,omitempty"`   // Ask before sending to new recipients
	BlockedKeywords    []string `yaml:"blocked_keywords,omitempty"`     // Keywords to block in subject/body
}

// AuthConfig defines how to authenticate to the upstream.
type AuthConfig struct {
	Type          string `yaml:"type"`
	CredentialEnv string `yaml:"credential_env"`
	Header        string `yaml:"header,omitempty"`
	Prefix        string `yaml:"prefix,omitempty"`
	Sealed        bool   `yaml:"sealed,omitempty"` // Credentials come from agent's sealed headers
}

// Rule defines a policy rule for an endpoint.
type Rule struct {
	Match     Match      `yaml:"match"`
	Action    string     `yaml:"action"`
	Message   string     `yaml:"message,omitempty"`
	RateLimit *RateLimit `yaml:"rate_limit,omitempty"`
	TimeRange *TimeRange `yaml:"time_range,omitempty"`
}

// Match defines the conditions for a rule to apply.
type Match struct {
	Method string `yaml:"method,omitempty"`
	Path   string `yaml:"path,omitempty"`

	// Exec-specific match fields (for adapter: exec)
	Command     string `yaml:"command,omitempty"`      // Glob match on executable path (e.g., "/usr/bin/python*")
	ArgsPattern string `yaml:"args_pattern,omitempty"` // Regex match on joined argument string
	CwdPattern  string `yaml:"cwd_pattern,omitempty"`  // Glob match on working directory
}

// RateLimit defines rate limiting for a rule.
type RateLimit struct {
	Max    int    `yaml:"max"`              // Maximum requests
	Window string `yaml:"window,omitempty"` // Time window (e.g., "1m", "1h")
}

// TimeRange defines when a rule is active.
type TimeRange struct {
	Hours []string `yaml:"hours,omitempty"` // e.g., ["09:00-17:00"]
	Days  []string `yaml:"days,omitempty"`  // e.g., ["mon", "tue", "wed", "thu", "fri"]
}

// validActions are the allowed action types.
var validActions = map[string]bool{
	"allow": true,
	"deny":  true,
	"ask":   true,
	"queue": true,
}

// LoadFromFile loads configuration from a YAML file.
func LoadFromFile(path string) (*Config, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open config file: %w", err)
	}
	defer f.Close()
	return LoadFromReader(f)
}

// LoadFromReader loads configuration from an io.Reader.
func LoadFromReader(r io.Reader) (*Config, error) {
	var cfg Config
	decoder := yaml.NewDecoder(r)
	decoder.KnownFields(true)
	if err := decoder.Decode(&cfg); err != nil {
		return nil, fmt.Errorf("parse yaml: %w", err)
	}

	// Apply defaults
	if cfg.Server.Listen == "" {
		cfg.Server.Listen = ":8080"
	}

	// Apply presets to endpoints
	if err := cfg.applyPresets(); err != nil {
		return nil, err
	}

	// Inject top-level tools: as an exec endpoint
	if cfg.Tools != nil {
		if cfg.Endpoints == nil {
			cfg.Endpoints = make(map[string]Endpoint)
		}
		if _, exists := cfg.Endpoints["exec"]; exists {
			return nil, fmt.Errorf("cannot use top-level 'tools:' when an endpoint named 'exec' already exists")
		}
		cfg.Endpoints["exec"] = Endpoint{
			Adapter: "exec",
			Rules:   cfg.Tools.Rules,
		}
	}

	// Validate
	if err := cfg.validate(); err != nil {
		return nil, err
	}

	return &cfg, nil
}

// applyPresets applies presets (builtin, external, and inline) to endpoints.
func (c *Config) applyPresets() error {
	// Build merged preset registry
	registry, err := c.buildPresetRegistry()
	if err != nil {
		return err
	}

	for name, ep := range c.Endpoints {
		if ep.Preset == "" {
			continue
		}

		preset, ok := registry[ep.Preset]
		if !ok {
			return fmt.Errorf("endpoint %q: unknown preset %q", name, ep.Preset)
		}

		// Apply preset defaults (user config overrides preset)
		if ep.Upstream == "" {
			ep.Upstream = preset.Upstream
		}
		if ep.DocsURL == "" {
			ep.DocsURL = preset.DocsURL
		}
		if ep.Auth.Type == "" {
			ep.Auth.Type = preset.AuthType
		}
		if ep.Adapter == "" && preset.Adapter != "" {
			ep.Adapter = preset.Adapter
		}

		// If capabilities are specified, expand them into rules.
		// User-defined rules are prepended (first-match-wins gives them priority).
		if len(ep.Capabilities) > 0 {
			capRules, err := expandCapabilities(name, preset, ep.Capabilities)
			if err != nil {
				return err
			}
			ep.Rules = append(ep.Rules, capRules...)
		} else if len(ep.Rules) == 0 {
			// No capabilities and no custom rules - default to deny all
			ep.Rules = []Rule{{
				Match:   Match{Method: "*"},
				Action:  "deny",
				Message: "No capabilities configured",
			}}
		}

		// Update the endpoint in the map
		c.Endpoints[name] = ep
	}
	return nil
}

// expandCapabilities converts user-specified capabilities into rules.
func expandCapabilities(endpointName string, preset PresetInfo, capabilities map[string]string) ([]Rule, error) {
	// Build a map of capability name to capability definition
	capMap := make(map[string]Capability)
	for _, cap := range preset.Capabilities {
		capMap[cap.Name] = cap
	}

	var rules []Rule
	for capName, action := range capabilities {
		cap, ok := capMap[capName]
		if !ok {
			return nil, fmt.Errorf("endpoint %q: unknown capability %q for preset %q", endpointName, capName, preset.Name)
		}

		// Validate action
		if !validActions[action] {
			return nil, fmt.Errorf("endpoint %q: invalid action %q for capability %q", endpointName, action, capName)
		}

		// Clone rules from capability and apply the user's action
		for _, rule := range cap.Rules {
			newRule := Rule{
				Match:   rule.Match,
				Action:  action,
				Message: rule.Message,
			}
			rules = append(rules, newRule)
		}
	}

	// Add a catch-all deny rule at the end
	rules = append(rules, Rule{
		Match:   Match{Method: "*"},
		Action:  "deny",
		Message: "Operation not permitted",
	})

	return rules, nil
}

// GetEndpointDescription returns the description for an endpoint.
// Priority: endpoint.Description > preset.Description > adapter name
func (c *Config) GetEndpointDescription(name string, ep Endpoint) string {
	// 1. Use explicit description if set
	if ep.Description != "" {
		return ep.Description
	}

	// 2. Use preset description if available
	if ep.Preset != "" {
		registry, err := c.buildPresetRegistry()
		if err == nil {
			if preset, ok := registry[ep.Preset]; ok && preset.Description != "" {
				return preset.Description
			}
		}
	}

	// 3. Fallback to adapter name
	adapter := strings.ToUpper(ep.Adapter)
	if adapter == "" {
		adapter = "HTTP"
	}
	return adapter
}

func (c *Config) validate() error {
	if _, err := authguard.ParseProxies(c.Server.TrustedProxies); err != nil {
		return fmt.Errorf("server.trusted_proxies: %v; use ranges such as 10.0.0.0/8 or single addresses", err)
	}

	// With a scoped approvals key, /ui/ is always served by the approvals API,
	// so an endpoint named "ui" could never be reached.
	if c.Server.ApprovalsReadKeyEnv != "" || c.Server.ApprovalsDecideKeyEnv != "" {
		if _, exists := c.Endpoints["ui"]; exists {
			return fmt.Errorf("endpoint %q: the name is reserved for the approvals API when approvals_read_key_env or approvals_decide_key_env is set; rename the endpoint", "ui")
		}
	}

	// Valid actions for command templates (allow and ask only; deny makes no sense for a defined command)
	validCommandActions := map[string]bool{
		"allow": true,
		"ask":   true,
	}

	// Validate conclaves
	for name, cc := range c.Conclaves {
		if cc.KeyEnv == "" {
			return fmt.Errorf("conclave %q: missing key_env", name)
		}
		for i, rule := range cc.Rules {
			if rule.Action == "" {
				continue
			}
			if !validActions[rule.Action] {
				return fmt.Errorf("conclave %q rule %d: invalid action %q", name, i, rule.Action)
			}
		}
		for cmdName, cmd := range cc.Commands {
			if cmd.Template == "" {
				return fmt.Errorf("conclave %q command %q: empty template", name, cmdName)
			}
			if cmd.Action != "" && !validCommandActions[cmd.Action] {
				return fmt.Errorf("conclave %q command %q: invalid action %q (must be allow or ask)", name, cmdName, cmd.Action)
			}
			for _, arg := range cmd.Args {
				placeholder := "{" + arg.Name + "}"
				if !strings.Contains(cmd.Template, placeholder) {
					return fmt.Errorf("conclave %q command %q: placeholder {%s} not found in template", name, cmdName, arg.Name)
				}
			}
		}
	}

	// Validate seal config
	if c.Server.Seal != nil {
		if c.Server.Seal.KeyEnv == "" {
			return fmt.Errorf("server.seal: missing key_env")
		}
	}

	for name, ep := range c.Endpoints {
		if len(ep.Capabilities) > 0 && ep.Preset == "" {
			return fmt.Errorf("endpoint %q: capabilities require a preset", name)
		}
		adapter := strings.ToLower(ep.Adapter)
		if adapter == "exec" {
			// Exec endpoints don't need upstream or auth
			for i, rule := range ep.Rules {
				if rule.Action == "" {
					continue
				}
				if !validActions[rule.Action] {
					return fmt.Errorf("endpoint %q rule %d: invalid action %q", name, i, rule.Action)
				}
			}
			continue
		}
		if adapter == "ssh" {
			if ep.SSH == nil {
				return fmt.Errorf("endpoint %q: ssh adapter requires ssh configuration", name)
			}
			if ep.SSH.Host == "" {
				return fmt.Errorf("endpoint %q: ssh.host is required", name)
			}
			if ep.SSH.Username == "" {
				return fmt.Errorf("endpoint %q: ssh.username is required", name)
			}
			if ep.Auth.CredentialEnv == "" {
				return fmt.Errorf("endpoint %q: auth.credential_env is required for ssh adapter", name)
			}
			if !ep.SSH.InsecureSkipVerify && ep.SSH.KnownHost == "" && ep.SSH.KnownHostsFile == "" {
				return fmt.Errorf("endpoint %q: ssh host key verification required (set known_host, known_hosts_file, or insecure_skip_verify)", name)
			}
			for i, rule := range ep.Rules {
				if rule.Action == "" {
					continue
				}
				if !validActions[rule.Action] {
					return fmt.Errorf("endpoint %q rule %d: invalid action %q", name, i, rule.Action)
				}
			}
			continue
		}
		// allowed_upstreams is only valid for HTTP adapter
		if len(ep.AllowedUpstreams) > 0 && adapter != "" && adapter != "http" {
			return fmt.Errorf("endpoint %q: allowed_upstreams is only valid for HTTP adapter", name)
		}
		// Must have at least upstream or allowed_upstreams for HTTP endpoints
		if ep.Upstream == "" && len(ep.AllowedUpstreams) == 0 {
			return fmt.Errorf("endpoint %q: missing upstream (set upstream or allowed_upstreams)", name)
		}
		// Validate allowed_upstreams patterns have valid HTTP/HTTPS scheme
		for _, pattern := range ep.AllowedUpstreams {
			u, err := url.Parse(strings.ReplaceAll(pattern, "*", "WILDCARD"))
			if err != nil || (u.Scheme != "http" && u.Scheme != "https") {
				return fmt.Errorf("endpoint %q: allowed_upstreams pattern %q must have http:// or https:// scheme", name, pattern)
			}
		}
		// Validate timeout
		if ep.Timeout != "" {
			if _, err := time.ParseDuration(ep.Timeout); err != nil {
				return fmt.Errorf("endpoint %q: invalid timeout %q: %w", name, ep.Timeout, err)
			}
		}
		if ep.Auth.Sealed {
			if ep.Auth.CredentialEnv != "" {
				return fmt.Errorf("endpoint %q: sealed and credential_env are mutually exclusive", name)
			}
			if c.Server.Seal == nil {
				return fmt.Errorf("endpoint %q: sealed requires server.seal configuration", name)
			}
		} else if ep.Auth.Type == "" || ep.Auth.CredentialEnv == "" {
			return fmt.Errorf("endpoint %q: missing auth configuration", name)
		}
		if ep.Auth.Type == "header" && ep.Auth.Header == "" {
			return fmt.Errorf("endpoint %q: auth type \"header\" requires header field", name)
		}
		for i, rule := range ep.Rules {
			if rule.Action == "" {
				continue
			}
			if !validActions[rule.Action] {
				return fmt.Errorf("endpoint %q rule %d: invalid action %q", name, i, rule.Action)
			}
		}
	}
	return nil
}

// ValidateEnv checks that all environment variables referenced by key_env
// fields are actually set in the process environment. Returns an error if
// any are missing; logs a warning if set but empty.
func (c *Config) ValidateEnv() error {
	for _, agent := range c.Agents {
		if agent.KeyEnv == "" {
			continue
		}
		val, ok := os.LookupEnv(agent.KeyEnv)
		if !ok {
			return fmt.Errorf("agent %q: environment variable %s not set (referenced by key_env)", agent.ID, agent.KeyEnv)
		}
		if val == "" {
			log.Printf("Warning: agent %q: environment variable %s is set but empty", agent.ID, agent.KeyEnv)
		}
	}

	for name, cc := range c.Conclaves {
		if cc.KeyEnv == "" {
			continue
		}
		val, ok := os.LookupEnv(cc.KeyEnv)
		if !ok {
			return fmt.Errorf("conclave %q: environment variable %s not set (referenced by key_env)", name, cc.KeyEnv)
		}
		if val == "" {
			log.Printf("Warning: conclave %q: environment variable %s is set but empty", name, cc.KeyEnv)
		}
	}

	if c.Server.AdminKeyEnv != "" {
		val, ok := os.LookupEnv(c.Server.AdminKeyEnv)
		if !ok {
			return fmt.Errorf("server: environment variable %s not set (referenced by admin_key_env)", c.Server.AdminKeyEnv)
		}
		if val == "" {
			log.Printf("Warning: server: environment variable %s is set but empty", c.Server.AdminKeyEnv)
		} else if keyValueMalformed(val) {
			log.Printf("Warning: server: environment variable %s (admin_key_env) has leading or trailing whitespace or a control character; HTTP clients cannot send it intact", c.Server.AdminKeyEnv)
		}
	}

	if c.Server.Seal != nil && c.Server.Seal.KeyEnv != "" {
		val, ok := os.LookupEnv(c.Server.Seal.KeyEnv)
		if !ok {
			return fmt.Errorf("server.seal: environment variable %s not set (referenced by key_env)", c.Server.Seal.KeyEnv)
		}
		if val == "" {
			log.Printf("Warning: server.seal: environment variable %s is set but empty", c.Server.Seal.KeyEnv)
		}
	}

	for _, sk := range []struct{ field, env string }{
		{"approvals_read_key_env", c.Server.ApprovalsReadKeyEnv},
		{"approvals_decide_key_env", c.Server.ApprovalsDecideKeyEnv},
	} {
		if sk.env == "" {
			continue
		}
		val, ok := os.LookupEnv(sk.env)
		if !ok {
			return fmt.Errorf("server: environment variable %s not set (referenced by %s)", sk.env, sk.field)
		}
		if val == "" {
			log.Printf("Warning: server: environment variable %s is set but empty, %s disabled", sk.env, sk.field)
		} else if keyValueMalformed(val) {
			return fmt.Errorf("server: environment variable %s (referenced by %s) has leading or trailing whitespace or a control character, for example a newline from a key file; remove it", sk.env, sk.field)
		}
	}

	return c.validateKeysUnique()
}

// keyValueMalformed reports whether a key has leading or trailing whitespace
// or contains a control character. HTTP strips surrounding whitespace from
// header values, so such a key can never be presented as configured, and a
// stripped copy could match another key.
func keyValueMalformed(val string) bool {
	if strings.TrimSpace(val) != val {
		return true
	}
	return strings.IndexFunc(val, unicode.IsControl) >= 0
}

// normalizeSecret returns a secret the way it would arrive in an HTTP header:
// without surrounding whitespace.
func normalizeSecret(val string) string {
	return strings.TrimSpace(val)
}

// validateKeysUnique refuses two keys that authenticate a caller and have the
// same value. Those keys are the scoped approvals keys, the admin key, every
// agent key and every conclave key. With equal keys one caller would silently
// be taken for another: an agent for another agent, or an agent for the admin.
//
// It also refuses such a key that equals another secret Wardgate holds: the
// JWT secret, the seal key, an upstream credential or a notification webhook
// header. Otherwise whoever holds that secret would get the rights of the
// key, or the holder of the key would get the power of the secret (for
// example minting agent JWTs, or using an upstream credential directly).
//
// Values are compared the way they arrive in an HTTP header: without
// surrounding whitespace. Empty keys are disabled and never compared.
func (c *Config) validateKeysUnique() error {
	type namedKey struct {
		desc   string // how error messages name the key; never the value
		prefix string // "server: " for server settings
		kind   string // "agent" or "conclave", for keys that have an id
		id     string
		env    string
		val    string
		fold   bool // compare case-insensitively (hex keys)
	}

	// Keys that authenticate a caller. The order decides which side an error
	// message names first.
	keys := []namedKey{}
	for _, sk := range []struct{ field, env string }{
		{"approvals_read_key_env", c.Server.ApprovalsReadKeyEnv},
		{"approvals_decide_key_env", c.Server.ApprovalsDecideKeyEnv},
		{"admin_key_env", c.Server.AdminKeyEnv},
	} {
		if sk.env != "" {
			keys = append(keys, namedKey{desc: fmt.Sprintf("%s (%s)", sk.field, sk.env), prefix: "server: ", env: sk.env, val: os.Getenv(sk.env)})
		}
	}
	for _, agent := range c.Agents {
		if agent.KeyEnv != "" {
			keys = append(keys, namedKey{desc: fmt.Sprintf("agent %q (%s)", agent.ID, agent.KeyEnv), kind: "agent", id: agent.ID, env: agent.KeyEnv, val: os.Getenv(agent.KeyEnv)})
		}
	}
	conclaveNames := make([]string, 0, len(c.Conclaves))
	for name := range c.Conclaves {
		conclaveNames = append(conclaveNames, name)
	}
	sort.Strings(conclaveNames)
	for _, name := range conclaveNames {
		if env := c.Conclaves[name].KeyEnv; env != "" {
			keys = append(keys, namedKey{desc: fmt.Sprintf("conclave %q (%s)", name, env), kind: "conclave", id: name, env: env, val: os.Getenv(env)})
		}
	}

	// Other secrets. They are compared with every key above, not with each
	// other: one upstream credential on several endpoints is fine.
	others := []namedKey{}
	if jwt := c.Server.JWT; jwt != nil {
		if jwt.Secret != "" {
			others = append(others, namedKey{desc: "server.jwt.secret", val: jwt.Secret})
		}
		if jwt.SecretEnv != "" {
			others = append(others, namedKey{desc: fmt.Sprintf("server.jwt.secret_env (%s)", jwt.SecretEnv), val: os.Getenv(jwt.SecretEnv)})
		}
	}
	if seal := c.Server.Seal; seal != nil && seal.KeyEnv != "" {
		others = append(others, namedKey{desc: fmt.Sprintf("server.seal.key_env (%s)", seal.KeyEnv), val: os.Getenv(seal.KeyEnv), fold: true})
	}
	endpointNames := make([]string, 0, len(c.Endpoints))
	for name := range c.Endpoints {
		endpointNames = append(endpointNames, name)
	}
	sort.Strings(endpointNames)
	for _, name := range endpointNames {
		if env := c.Endpoints[name].Auth.CredentialEnv; env != "" {
			others = append(others, namedKey{desc: fmt.Sprintf("endpoint %q credential_env (%s)", name, env), val: os.Getenv(env)})
		}
	}
	if wh := c.Notify.Webhook; wh != nil {
		headerNames := make([]string, 0, len(wh.Headers))
		for header := range wh.Headers {
			headerNames = append(headerNames, header)
		}
		sort.Strings(headerNames)
		for _, header := range headerNames {
			val := wh.Headers[header]
			desc := fmt.Sprintf("notify.webhook.headers %q", header)
			others = append(others, namedKey{desc: desc, val: val})
			// Also the value after a scheme word, as in "Bearer <token>".
			if _, rest, ok := strings.Cut(normalizeSecret(val), " "); ok {
				others = append(others, namedKey{desc: desc, val: rest})
			}
		}
	}

	for i, k := range keys {
		a := normalizeSecret(k.val)
		if a == "" {
			continue
		}
		candidates := append(append([]namedKey{}, keys[i+1:]...), others...)
		for _, other := range candidates {
			b := normalizeSecret(other.val)
			if b == "" {
				continue
			}
			if a != b && !(other.fold && strings.EqualFold(a, b)) {
				continue
			}
			if k.kind != "" && k.kind == other.kind && k.env == other.env {
				return fmt.Errorf("%ss %q and %q both use %s; each %s needs its own key", k.kind, k.id, other.id, k.env, k.kind)
			}
			return fmt.Errorf("%s%s has the same value as %s; each key must be unique", k.prefix, k.desc, other.desc)
		}
	}
	return nil
}
