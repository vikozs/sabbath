package webhook

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/vikozs/sabbath/internal/policy"
)

func cfg() policy.Config {
	return policy.Config{
		ExemptGroups:             []string{"sabbath-breakglass", "system:masters"},
		ExemptAllServiceAccounts: true,
		ExemptNodes:              true,
		GatedServiceAccounts:     []string{"system:serviceaccount:argocd:argocd-application-controller"},
		GatedResources: []policy.GatedResource{
			{Group: "apps", Resource: "deployments"},
			{Group: "", Resource: "secrets"},
		},
	}
}

func review(op, user string, groups []string, group, resource, sub string) []byte {
	ar := map[string]any{
		"apiVersion": "admission.k8s.io/v1",
		"kind":       "AdmissionReview",
		"request": map[string]any{
			"uid":         "req-1",
			"operation":   op,
			"namespace":   "default",
			"subResource": sub,
			"userInfo":    map[string]any{"username": user, "groups": groups},
			"resource":    map[string]any{"group": group, "version": "v1", "resource": resource},
		},
	}
	b, _ := json.Marshal(ar)
	return b
}

func post(t *testing.T, h *Handler, body []byte) admissionResponse {
	t.Helper()
	srv := httptest.NewServer(h)
	defer srv.Close()
	resp, err := http.Post(srv.URL+"/validate", "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatalf("post: %v", err)
	}
	defer resp.Body.Close()
	var out admissionReview
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if out.Response == nil {
		t.Fatal("nil response")
	}
	if out.Response.UID != "req-1" {
		t.Errorf("uid not echoed: %q", out.Response.UID)
	}
	return *out.Response
}

func TestEnforceBlocksHumanDuringFreeze(t *testing.T) {
	h := &Handler{Cfg: cfg(), Mode: "enforce", State: StaticState(true)}
	r := post(t, h, review("UPDATE", "alice", []string{"developers"}, "apps", "deployments", ""))
	if r.Allowed {
		t.Error("human deployment update during freeze must be denied in enforce mode")
	}
	if r.Status == nil || r.Status.Code != http.StatusForbidden {
		t.Error("denied response must carry a 403 status")
	}
}

func TestWarnModeAllowsWithWarning(t *testing.T) {
	h := &Handler{Cfg: cfg(), Mode: "warn", State: StaticState(true)}
	r := post(t, h, review("UPDATE", "alice", []string{"developers"}, "apps", "deployments", ""))
	if !r.Allowed {
		t.Error("warn mode must allow")
	}
	if len(r.Warnings) == 0 {
		t.Error("warn mode must attach a warning")
	}
}

func TestServiceAccountAllowed(t *testing.T) {
	h := &Handler{Cfg: cfg(), Mode: "enforce", State: StaticState(true)}
	r := post(t, h, review("UPDATE", "system:serviceaccount:payments:ctrl", []string{"system:serviceaccounts"}, "apps", "deployments", ""))
	if !r.Allowed {
		t.Error("service account must be allowed")
	}
}

func TestGatedServiceAccountBlocked(t *testing.T) {
	h := &Handler{Cfg: cfg(), Mode: "enforce", State: StaticState(true)}
	r := post(t, h, review("CREATE", "system:serviceaccount:argocd:argocd-application-controller", []string{"system:serviceaccounts"}, "apps", "deployments", ""))
	if r.Allowed {
		t.Error("explicitly gated CD service account must be blocked")
	}
}

func TestStatusSubresourceAllowed(t *testing.T) {
	h := &Handler{Cfg: cfg(), Mode: "enforce", State: StaticState(true)}
	r := post(t, h, review("UPDATE", "alice", []string{"developers"}, "apps", "deployments", "status"))
	if !r.Allowed {
		t.Error("status subresource must be allowed")
	}
}

func TestNotFrozenAllows(t *testing.T) {
	h := &Handler{Cfg: cfg(), Mode: "enforce", State: StaticState(false)}
	r := post(t, h, review("DELETE", "alice", []string{"developers"}, "apps", "deployments", ""))
	if !r.Allowed {
		t.Error("nothing blocked when not frozen")
	}
}

func TestBreakGlassAllowed(t *testing.T) {
	h := &Handler{Cfg: cfg(), Mode: "enforce", State: StaticState(true)}
	r := post(t, h, review("DELETE", "oncall", []string{"sabbath-breakglass"}, "apps", "deployments", ""))
	if !r.Allowed {
		t.Error("break-glass group must bypass")
	}
}

func TestHealthz(t *testing.T) {
	h := &Handler{Cfg: cfg(), Mode: "enforce", State: StaticState(true)}
	srv := httptest.NewServer(h)
	defer srv.Close()
	resp, err := http.Get(srv.URL + "/healthz")
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("healthz failed: %v %v", err, resp)
	}
}
