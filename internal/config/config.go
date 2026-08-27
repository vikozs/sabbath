// Package config is the user-facing configuration and the defaults. It converts
// into the schedule.Schedule and policy.Config used by the rest of the tool, so
// there is one place that defines "what safe looks like".
package config

import (
	"encoding/json"
	"fmt"
	"os"

	"github.com/vikozs/sabbath/internal/policy"
	"github.com/vikozs/sabbath/internal/schedule"
)

// WindowSpec is the serialisable form of a recurring window.
type WindowSpec struct {
	Name      string `json:"name"`
	StartDay  string `json:"startDay"`
	StartTime string `json:"startTime"`
	EndDay    string `json:"endDay"`
	EndTime   string `json:"endTime"`
}

// ResourceSpec is a gated apiGroup+resource.
type ResourceSpec struct {
	Group    string `json:"group"`
	Resource string `json:"resource"`
}

// Config is the whole configuration.
type Config struct {
	// Identity / placement
	Namespace  string `json:"namespace"`
	ParamName  string `json:"paramName"`
	PolicyName string `json:"policyName"`
	Image      string `json:"image"`

	// Schedule
	Timezone string       `json:"timezone"`
	Windows  []WindowSpec `json:"windows"`

	// Enforcement
	Mode    string `json:"mode"`    // off | warn | enforce
	Backend string `json:"backend"` // vap (default) | webhook (fallback for <1.30)

	// Webhook backend options
	WebhookCertManager bool `json:"webhookCertManager"` // render a cert-manager Certificate + CA injection

	// Exemptions
	ExemptUsers              []string `json:"exemptUsers"`
	ExemptGroups             []string `json:"exemptGroups"`
	ExemptAllServiceAccounts bool     `json:"exemptAllServiceAccounts"`
	ExemptNodes              bool     `json:"exemptNodes"`
	GatedServiceAccounts     []string `json:"gatedServiceAccounts"`

	// Scope
	GatedResources   []ResourceSpec `json:"gatedResources"`
	ExemptNamespaces []string       `json:"exemptNamespaces"`
}

// Defaults returns the recommended safe posture: humans gated, all service
// accounts and nodes exempt, a break-glass group and cluster-admins exempt,
// weekend freeze in Europe/Ljubljana, warn mode (never enforce on first install).
func Defaults() Config {
	return Config{
		Namespace:  "sabbath-system",
		ParamName:  "sabbath-freeze",
		PolicyName: "sabbath-freeze",
		Image:      "ghcr.io/vikozs/sabbath:latest",
		Timezone:   "Europe/Ljubljana",
		Windows: []WindowSpec{
			{Name: "weekend", StartDay: "fri", StartTime: "16:00", EndDay: "mon", EndTime: "06:00"},
		},
		Mode:                     "warn",
		Backend:                  "vap",
		WebhookCertManager:       true,
		ExemptGroups:             []string{"sabbath-breakglass", "system:masters"},
		ExemptAllServiceAccounts: true,
		ExemptNodes:              true,
		GatedServiceAccounts:     nil,
		GatedResources:           DefaultGatedResources(),
		ExemptNamespaces:         []string{"kube-system", "kube-node-lease", "kube-public"},
	}
}

// DefaultGatedResources is the default set of resources a human is blocked from
// mutating during a freeze. Deliberately excludes status/leases/events, which
// are never listed here, so controllers keep functioning.
func DefaultGatedResources() []ResourceSpec {
	return []ResourceSpec{
		{"apps", "deployments"},
		{"apps", "statefulsets"},
		{"apps", "daemonsets"},
		{"apps", "replicasets"},
		{"", "configmaps"},
		{"", "secrets"},
		{"", "services"},
		{"", "persistentvolumeclaims"},
		{"batch", "jobs"},
		{"batch", "cronjobs"},
		{"rbac.authorization.k8s.io", "roles"},
		{"rbac.authorization.k8s.io", "rolebindings"},
		{"rbac.authorization.k8s.io", "clusterroles"},
		{"rbac.authorization.k8s.io", "clusterrolebindings"},
		{"networking.k8s.io", "ingresses"},
		{"networking.k8s.io", "networkpolicies"},
		{"route.openshift.io", "routes"},
		{"apiextensions.k8s.io", "customresourcedefinitions"},
	}
}

// Load reads a JSON config file and fills any unset fields from Defaults.
// (JSON is used to stay dependency-free; YAML support is a documented follow-up.)
func Load(path string) (Config, error) {
	cfg := Defaults()
	if path == "" {
		return cfg, nil
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return cfg, err
	}
	// Overlay the file onto defaults: unmarshal into the already-defaulted struct.
	if err := json.Unmarshal(b, &cfg); err != nil {
		return cfg, fmt.Errorf("parse %s: %w (config files are JSON in this version)", path, err)
	}
	return cfg, cfg.Validate()
}

func (c Config) Validate() error {
	switch c.Mode {
	case "off", "warn", "enforce":
	default:
		return fmt.Errorf("mode must be off|warn|enforce, got %q", c.Mode)
	}
	switch c.Backend {
	case "", "vap", "webhook":
	default:
		return fmt.Errorf("backend must be vap|webhook, got %q", c.Backend)
	}
	if c.Namespace == "" || c.ParamName == "" || c.PolicyName == "" {
		return fmt.Errorf("namespace, paramName and policyName must be set")
	}
	if len(c.Windows) == 0 {
		return fmt.Errorf("at least one window is required")
	}
	_, err := c.Schedule()
	return err
}

// Schedule builds the schedule.Schedule.
func (c Config) Schedule() (*schedule.Schedule, error) {
	var ws []schedule.Window
	for _, w := range c.Windows {
		win, err := schedule.NewWindow(w.Name, w.StartDay, w.StartTime, w.EndDay, w.EndTime)
		if err != nil {
			return nil, err
		}
		ws = append(ws, win)
	}
	return schedule.Load(c.Timezone, ws, nil)
}

// PolicyConfig builds the policy.Config.
func (c Config) PolicyConfig() policy.Config {
	var gr []policy.GatedResource
	for _, r := range c.GatedResources {
		gr = append(gr, policy.GatedResource{Group: r.Group, Resource: r.Resource})
	}
	return policy.Config{
		ExemptUsers:              c.ExemptUsers,
		ExemptGroups:             c.ExemptGroups,
		ExemptAllServiceAccounts: c.ExemptAllServiceAccounts,
		ExemptNodes:              c.ExemptNodes,
		GatedServiceAccounts:     c.GatedServiceAccounts,
		GatedResources:           gr,
	}
}
