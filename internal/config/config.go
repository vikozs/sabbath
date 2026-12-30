// Package config is the user-facing configuration and the defaults. It converts
// into the schedule.Schedule and policy.Config used by the rest of the tool, so
// there is one place that defines "what safe looks like".
package config

import (
	"encoding/json"
	"fmt"
	"os"
	"regexp"
	"strings"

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
	ExemptSystemComponents   bool     `json:"exemptSystemComponents"` // kube-controller-manager, kube-scheduler, API server
	GatedServiceAccounts     []string `json:"gatedServiceAccounts"`

	// Scope
	GatedResources   []ResourceSpec `json:"gatedResources"`
	ExemptNamespaces []string       `json:"exemptNamespaces"`
}

// DefaultImage is the controller image used when none is configured. Release
// builds pin it to their own version (see cmd/sabbath).
var DefaultImage = "ghcr.io/vikozs/sabbath:latest"

// Defaults returns the recommended safe posture: humans gated, all service
// accounts, nodes and control-plane components exempt, a break-glass group and
// the built-in admin groups exempt, weekend freeze in Europe/Ljubljana, warn mode (never enforce on first install).
func Defaults() Config {
	return Config{
		Namespace:  "sabbath-system",
		ParamName:  "sabbath-freeze",
		PolicyName: "sabbath-freeze",
		Image:      DefaultImage,
		Timezone:   "Europe/Ljubljana",
		Windows: []WindowSpec{
			{Name: "weekend", StartDay: "fri", StartTime: "16:00", EndDay: "mon", EndTime: "06:00"},
		},
		Mode:                     "warn",
		Backend:                  "vap",
		WebhookCertManager:       true,
		ExemptGroups:             []string{"sabbath-breakglass", "system:masters", "system:cluster-admins"},
		ExemptAllServiceAccounts: true,
		ExemptNodes:              true,
		ExemptSystemComponents:   true,
		GatedServiceAccounts:     nil,
		GatedResources:           DefaultGatedResources(),
		ExemptNamespaces:         []string{"kube-system", "kube-node-lease", "kube-public"},
	}
}

// DefaultGatedResources is the default set of resources a human is blocked from
// mutating during a freeze. Deliberately excludes status/leases/events, which
// are never listed here, so controllers keep functioning. The scale subresource
// is listed because `kubectl scale` is a workload change made by hand; the
// autoscaler is a service account and stays exempt.
func DefaultGatedResources() []ResourceSpec {
	return []ResourceSpec{
		{"apps", "deployments"},
		{"apps", "statefulsets"},
		{"apps", "daemonsets"},
		{"apps", "replicasets"},
		{"apps", "deployments/scale"},
		{"apps", "statefulsets/scale"},
		{"apps", "replicasets/scale"},
		{"", "namespaces"},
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
	// The lists of objects are cleared first: decoding into an existing slice
	// reuses its elements, so a field missing in the file would silently take the
	// value of the default element at the same index.
	defWindows, defGated := cfg.Windows, cfg.GatedResources
	cfg.Windows, cfg.GatedResources = nil, nil
	if err := json.Unmarshal(b, &cfg); err != nil {
		return cfg, fmt.Errorf("parse %s: %w (config files are JSON in this version)", path, err)
	}
	if cfg.Windows == nil {
		cfg.Windows = defWindows
	}
	if cfg.GatedResources == nil {
		cfg.GatedResources = defGated
	}
	return cfg, cfg.Validate()
}

// objectName is what Kubernetes accepts as the name of the objects we create.
var objectName = regexp.MustCompile(`^[a-z0-9]([-a-z0-9.]*[a-z0-9])?$`)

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
	for _, n := range []string{c.Namespace, c.ParamName, c.PolicyName} {
		if !objectName.MatchString(n) {
			return fmt.Errorf("%q is not a valid Kubernetes object name", n)
		}
	}
	if len(c.GatedResources) == 0 {
		return fmt.Errorf("gatedResources must not be empty (use mode off to stop gating)")
	}
	for _, r := range c.GatedResources {
		if r.Resource == "" {
			return fmt.Errorf("gatedResources: an entry for group %q has no resource", r.Group)
		}
	}
	for _, w := range c.Windows {
		// The name travels to the clock inside --window=name:day:HH:MM:day:HH:MM.
		if w.Name == "" || strings.ContainsAny(w.Name, ":\r\n\t") {
			return fmt.Errorf("window name %q must be set and must not contain a colon or a line break", w.Name)
		}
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
		ExemptSystemComponents:   c.ExemptSystemComponents,
		ExemptNamespaces:         c.ExemptNamespaces,
		GatedServiceAccounts:     c.GatedServiceAccounts,
		GatedResources:           gr,
	}
}
