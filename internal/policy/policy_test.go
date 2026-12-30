package policy

import "testing"

// The default posture used across tests: humans gated, all SAs + nodes exempt,
// a break-glass group, and the CD controller explicitly gated.
func baseCfg() Config {
	return Config{
		ExemptGroups:             []string{"sabbath-breakglass", "system:masters"},
		ExemptAllServiceAccounts: true,
		ExemptNodes:              true,
		GatedServiceAccounts:     []string{"system:serviceaccount:argocd:argocd-application-controller"},
		GatedResources: []GatedResource{
			{"apps", "deployments"},
			{"", "configmaps"},
			{"", "secrets"},
			{"rbac.authorization.k8s.io", "rolebindings"},
		},
	}
}

func human(op, group, resource, sub string) Request {
	return Request{Operation: op, Username: "alice", Groups: []string{"developers"}, Group: group, Resource: resource, Subresource: sub}
}

// These mirror the fixture table in sabbath-KNOWLEDGE.md exactly.

func TestHumanUpdateDeploymentDuringFreezeBlocked(t *testing.T) {
	d := Decide(baseCfg(), true, human("UPDATE", "apps", "deployments", ""))
	if !d.Blocked {
		t.Fatalf("human deployment update during freeze must be blocked, got %+v", d)
	}
}

func TestServiceAccountAllowedDuringFreeze(t *testing.T) {
	r := Request{Operation: "UPDATE", Username: "system:serviceaccount:payments:controller",
		Groups: []string{"system:serviceaccounts", "system:serviceaccounts:payments"}, Group: "apps", Resource: "deployments"}
	if Decide(baseCfg(), true, r).Blocked {
		t.Error("ordinary service account must be allowed during freeze")
	}
}

func TestStatusSubresourceAllowedDuringFreeze(t *testing.T) {
	if Decide(baseCfg(), true, human("UPDATE", "apps", "deployments", "status")).Blocked {
		t.Error("status subresource writes must never be blocked")
	}
}

func TestLeaseUpdateAllowedDuringFreeze(t *testing.T) {
	// Leases are not in the gated set, so even a human update would pass; more
	// importantly, kube-controller-manager acts as a service account.
	r := Request{Operation: "UPDATE", Username: "system:serviceaccount:kube-system:kube-controller-manager",
		Group: "coordination.k8s.io", Resource: "leases"}
	if Decide(baseCfg(), true, r).Blocked {
		t.Error("lease updates must be allowed (leader election must keep working)")
	}
}

func TestBreakGlassUserAllowedDuringFreeze(t *testing.T) {
	r := Request{Operation: "DELETE", Username: "oncall", Groups: []string{"sabbath-breakglass"},
		Group: "apps", Resource: "deployments"}
	if Decide(baseCfg(), true, r).Blocked {
		t.Error("break-glass group must bypass the freeze")
	}
}

func TestClusterAdminGroupExempt(t *testing.T) {
	r := Request{Operation: "DELETE", Username: "kubeadmin", Groups: []string{"system:masters"},
		Group: "apps", Resource: "deployments"}
	if Decide(baseCfg(), true, r).Blocked {
		t.Error("system:masters is a configured exempt group")
	}
}

func TestGatedCDServiceAccountBlocked(t *testing.T) {
	// The ArgoCD controller is a service account, but explicitly gated -> blocked.
	r := Request{Operation: "CREATE", Username: "system:serviceaccount:argocd:argocd-application-controller",
		Groups: []string{"system:serviceaccounts"}, Group: "apps", Resource: "deployments"}
	if !Decide(baseCfg(), true, r).Blocked {
		t.Error("explicitly gated CD service account must be blocked during freeze")
	}
}

func TestNothingBlockedWhenNotFrozen(t *testing.T) {
	if Decide(baseCfg(), false, human("DELETE", "apps", "deployments", "")).Blocked {
		t.Error("nothing is blocked outside the freeze window")
	}
}

func TestReadsNotMutating(t *testing.T) {
	// Reads never reach admission, but guard the model anyway.
	for _, op := range []string{"CONNECT", "get", "list", "watch"} {
		if Decide(baseCfg(), true, human(op, "apps", "deployments", "")).Blocked {
			t.Errorf("op %q must not be treated as a blocked mutation", op)
		}
	}
}

func TestUngatedResourceAllowed(t *testing.T) {
	// pods are not in the gated set in baseCfg.
	if Decide(baseCfg(), true, human("CREATE", "", "pods", "")).Blocked {
		t.Error("resource outside the gated set must be allowed")
	}
}

func TestScaleNamespacesAndSystemComponents(t *testing.T) {
	c := Config{
		GatedResources: []GatedResource{
			{"apps", "deployments"}, {"apps", "deployments/scale"}, {"", "namespaces"},
		},
		ExemptNamespaces:       []string{"kube-system"},
		ExemptSystemComponents: true,
	}
	req := func(user, group, res, sub, ns string) Request {
		return Request{Operation: "UPDATE", Username: user, Group: group, Resource: res, Subresource: sub, Namespace: ns}
	}
	for _, tc := range []struct {
		name string
		r    Request
		want bool
	}{
		{"scale by hand", req("alice", "apps", "deployments", "scale", "web"), true},
		{"status", req("alice", "apps", "deployments", "status", "web"), false},
		{"namespace object", req("alice", "", "namespaces", "", "web"), true},
		{"exempt namespace", req("alice", "apps", "deployments", "", "kube-system"), false},
		{"controller manager", req("system:kube-controller-manager", "apps", "deployments", "", "web"), false},
	} {
		if d := Decide(c, true, tc.r); d.Blocked != tc.want {
			t.Errorf("%s: blocked=%v (%s), want %v", tc.name, d.Blocked, d.Reason, tc.want)
		}
	}
}
