// Package policy encodes the admission decision: given the freeze state, a
// request, and the exemption/scope configuration, decide whether the request is
// blocked. This is the single source of truth that both `sabbath simulate` and
// the rendered ValidatingAdmissionPolicy CEL are built from, so the preview and
// the real enforcement can never drift.
package policy

import "strings"

// GatedResource is one apiGroup+resource that the freeze applies to.
type GatedResource struct {
	Group    string // "" for core
	Resource string // plural, e.g. "deployments" or "deployments/scale"
}

func (g GatedResource) String() string {
	if g.Group == "" {
		return g.Resource
	}
	return g.Resource + "." + g.Group
}

// SystemComponentUsers are the control-plane identities that are neither service
// accounts nor nodes. Blocking them would stop the built-in controllers.
var SystemComponentUsers = []string{
	"system:kube-controller-manager",
	"system:kube-scheduler",
	"system:apiserver",
}

// Config is the static part of the policy: everything except "is it frozen now".
// It is rendered into the VAP at install time; only the freeze flag is dynamic.
type Config struct {
	// Subjects that are never blocked.
	ExemptUsers              []string // exact usernames
	ExemptGroups             []string // e.g. "sabbath-breakglass", "system:masters"
	ExemptAllServiceAccounts bool     // exempt every system:serviceaccount:* (default true)
	ExemptNodes              bool     // exempt system:node:* and system:nodes (default true)
	ExemptSystemComponents   bool     // exempt SystemComponentUsers (default true)
	// Service accounts to block anyway, despite ExemptAllServiceAccounts
	// (the opt-in that lets you freeze the CD controller).
	GatedServiceAccounts []string // exact usernames, e.g. system:serviceaccount:argocd:argocd-application-controller

	// Resources in scope. Empty means "the default set" is expected to be filled
	// by config.Defaults; the policy engine treats empty as "match nothing".
	GatedResources []GatedResource
	// Subresources are gated only when listed by name ("deployments/scale"), so
	// status and the rest stay live.

	// Namespaces whose contents are never gated.
	ExemptNamespaces []string
}

// Request is the subset of an AdmissionRequest the decision needs.
type Request struct {
	Operation   string // CREATE | UPDATE | DELETE | CONNECT
	Username    string
	Groups      []string
	Group       string // API group of the resource ("" for core)
	Resource    string // plural resource
	Subresource string // "" for the main resource
	Namespace   string
}

// Decision is the outcome.
type Decision struct {
	Blocked bool
	Reason  string
}

var mutatingOps = map[string]bool{"CREATE": true, "UPDATE": true, "DELETE": true}

// Decide returns whether the request is blocked. frozen is the current schedule
// state. The logic here is deliberately identical in structure to the rendered
// CEL matchConditions: freeze active AND mutating op on a gated resource
// AND namespace not exempt AND subject not exempt.
func Decide(cfg Config, frozen bool, r Request) Decision {
	if !frozen {
		return Decision{false, "freeze not active"}
	}
	if !mutatingOps[strings.ToUpper(r.Operation)] {
		return Decision{false, "not a mutating operation"}
	}
	if !gated(cfg, r) {
		if r.Subresource != "" {
			return Decision{false, "subresource not in gated set"}
		}
		return Decision{false, "resource not in gated set"}
	}
	for _, ns := range cfg.ExemptNamespaces {
		if r.Namespace == ns {
			return Decision{false, "namespace exempt"}
		}
	}
	if exempt(cfg, r) {
		return Decision{false, "subject exempt"}
	}
	return Decision{true, "change freeze active"}
}

func gated(cfg Config, r Request) bool {
	want := r.Resource
	if r.Subresource != "" {
		want += "/" + r.Subresource
	}
	for _, g := range cfg.GatedResources {
		if g.Group == r.Group && g.Resource == want {
			return true
		}
	}
	return false
}

func exempt(cfg Config, r Request) bool {
	// Explicit gated service accounts are blocked even if SAs are exempt.
	for _, sa := range cfg.GatedServiceAccounts {
		if r.Username == sa {
			return false // not exempt: we want to block it
		}
	}
	for _, u := range cfg.ExemptUsers {
		if r.Username == u {
			return true
		}
	}
	for _, g := range cfg.ExemptGroups {
		for _, rg := range r.Groups {
			if rg == g {
				return true
			}
		}
	}
	if cfg.ExemptAllServiceAccounts && strings.HasPrefix(r.Username, "system:serviceaccount:") {
		return true
	}
	if cfg.ExemptNodes && (strings.HasPrefix(r.Username, "system:node:") || hasGroup(r.Groups, "system:nodes")) {
		return true
	}
	if cfg.ExemptSystemComponents {
		for _, u := range SystemComponentUsers {
			if r.Username == u {
				return true
			}
		}
	}
	return false
}

func hasGroup(groups []string, want string) bool {
	for _, g := range groups {
		if g == want {
			return true
		}
	}
	return false
}
