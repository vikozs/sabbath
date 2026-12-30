// Package webhook is the fallback enforcement path for clusters older than the
// ValidatingAdmissionPolicy GA (Kubernetes 1.30 / OpenShift 4.17). It is a
// validating admission webhook that reuses internal/policy.Decide verbatim, so a
// pre-1.30 cluster gets exactly the same freeze semantics as the VAP path with no
// second implementation to drift.
//
// Unlike the VAP, a webhook sits in the mutating request path and is therefore an
// availability dependency: run it HA and keep failurePolicy: Ignore (the default
// this tool renders) so a webhook outage cannot block changes.
package webhook

import (
	"encoding/json"
	"io"
	"log"
	"net/http"

	"github.com/vikozs/sabbath/internal/policy"
)

// StateProvider reports whether the freeze is currently active. Implementations
// read the same ConfigMap param the clock writes (so the webhook and VAP share
// one source of truth), or return a fixed value in tests.
type StateProvider interface {
	Active() bool
}

// StaticState is a fixed StateProvider for tests.
type StaticState bool

func (s StaticState) Active() bool { return bool(s) }

// maxBody bounds an AdmissionReview. An UPDATE carries the object twice, and a
// request we refuse to read is one the API server lets through (failurePolicy
// Ignore), so this is generous.
const maxBody = 16 << 20

// Handler validates AdmissionReview requests.
type Handler struct {
	Cfg   policy.Config
	Mode  string // warn | enforce (off means the webhook config is not installed)
	State StateProvider
}

// admissionReview is the subset of admission.k8s.io/v1 we read and write.
type admissionReview struct {
	APIVersion string             `json:"apiVersion"`
	Kind       string             `json:"kind"`
	Request    *admissionRequest  `json:"request,omitempty"`
	Response   *admissionResponse `json:"response,omitempty"`
}

type admissionRequest struct {
	UID         string   `json:"uid"`
	Operation   string   `json:"operation"`
	Namespace   string   `json:"namespace"`
	Name        string   `json:"name"`
	SubResource string   `json:"subResource"`
	UserInfo    userInfo `json:"userInfo"`
	Resource    gvr      `json:"resource"`
}

type userInfo struct {
	Username string   `json:"username"`
	Groups   []string `json:"groups"`
}

type gvr struct {
	Group    string `json:"group"`
	Version  string `json:"version"`
	Resource string `json:"resource"`
}

type admissionResponse struct {
	UID      string   `json:"uid"`
	Allowed  bool     `json:"allowed"`
	Status   *status  `json:"status,omitempty"`
	Warnings []string `json:"warnings,omitempty"`
	// The API server records these in its audit log, prefixed with the webhook name.
	AuditAnnotations map[string]string `json:"auditAnnotations,omitempty"`
}

type status struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

// Decide maps an AdmissionReview request to a policy decision. Exported so the
// wiring and tests share one path.
func (h *Handler) decide(req *admissionRequest) (allowed bool, warnings []string, msg string) {
	pr := policy.Request{
		Operation:   req.Operation,
		Username:    req.UserInfo.Username,
		Groups:      req.UserInfo.Groups,
		Group:       req.Resource.Group,
		Resource:    req.Resource.Resource,
		Subresource: req.SubResource,
		Namespace:   req.Namespace,
	}
	d := policy.Decide(h.Cfg, h.State.Active(), pr)
	if !d.Blocked {
		return true, nil, ""
	}
	log.Printf("freeze: mode=%s user=%q op=%s resource=%s.%s/%s ns=%q name=%q",
		h.Mode, pr.Username, pr.Operation, pr.Resource, pr.Group, pr.Subresource, pr.Namespace, req.Name)
	message := "sabbath: change freeze active. This change is gated; use the break-glass group or run: sabbath lift --reason <ID>."
	if h.Mode == "enforce" {
		return false, nil, message
	}
	// warn mode: allow, but attach a warning so the user sees it.
	return true, []string{message}, ""
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == "/healthz" {
		if s, ok := h.State.(interface{ Ready() bool }); ok && !s.Ready() {
			http.Error(w, "the freeze flag has not been read yet", http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusOK)
		io.WriteString(w, "ok")
		return
	}
	if r.Method != http.MethodPost {
		http.Error(w, "expected POST", http.StatusMethodNotAllowed)
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, maxBody+1))
	if err != nil {
		log.Printf("cannot read an AdmissionReview, the API server will allow the request: %v", err)
		http.Error(w, "read body", http.StatusBadRequest)
		return
	}
	if len(body) > maxBody {
		log.Printf("AdmissionReview larger than %d bytes, the API server will allow the request", maxBody)
		http.Error(w, "AdmissionReview too large", http.StatusRequestEntityTooLarge)
		return
	}
	var in admissionReview
	if err := json.Unmarshal(body, &in); err != nil || in.Request == nil {
		http.Error(w, "invalid AdmissionReview", http.StatusBadRequest)
		return
	}

	allowed, warnings, msg := h.decide(in.Request)
	resp := admissionReview{
		APIVersion: "admission.k8s.io/v1",
		Kind:       "AdmissionReview",
		Response: &admissionResponse{
			UID:      in.Request.UID,
			Allowed:  allowed,
			Warnings: warnings,
		},
	}
	if !allowed {
		resp.Response.AuditAnnotations = map[string]string{"freeze": "denied"}
	} else if len(warnings) > 0 {
		resp.Response.AuditAnnotations = map[string]string{"freeze": "would-deny"}
	}
	if !allowed {
		resp.Response.Status = &status{Code: http.StatusForbidden, Message: msg}
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(resp)
}
