package render

import (
	"strings"
	"testing"

	"github.com/vikozs/sabbath/internal/config"
)

func TestAllRendersExpectedKinds(t *testing.T) {
	out := All(config.Defaults())
	for _, kind := range []string{
		"kind: Namespace", "kind: ConfigMap", "kind: ServiceAccount",
		"kind: Role\n", "kind: RoleBinding", "kind: Deployment",
		"kind: ValidatingAdmissionPolicy\n", "kind: ValidatingAdmissionPolicyBinding",
	} {
		if !strings.Contains(out, kind) {
			t.Errorf("expected %q in rendered manifests", kind)
		}
	}
}

func TestPolicyFailsOpen(t *testing.T) {
	p := Policy(config.Defaults())
	if !strings.Contains(p, "failurePolicy: Ignore") {
		t.Error("policy must fail open (Ignore) so a policy error cannot brick writes")
	}
	if !strings.Contains(p, "parameterNotFoundAction: Allow") == strings.Contains(p, "paramRef") {
		// paramRef lives in the binding, not the policy; just assert policy has paramKind
	}
	if !strings.Contains(p, "kind: ConfigMap") {
		t.Error("policy must declare the ConfigMap paramKind")
	}
}

func TestBindingActionsByMode(t *testing.T) {
	cfg := config.Defaults()

	cfg.Mode = "enforce"
	if b := Binding(cfg); !strings.Contains(b, `validationActions: ["Deny"]`) {
		t.Errorf("enforce mode must Deny, got:\n%s", b)
	}
	cfg.Mode = "warn"
	if b := Binding(cfg); !strings.Contains(b, `validationActions: ["Warn", "Audit"]`) {
		t.Errorf("warn mode must Warn+Audit, got:\n%s", b)
	}
	cfg.Mode = "off"
	if b := Binding(cfg); b != "" {
		t.Errorf("off mode must render no binding, got:\n%s", b)
	}
}

func TestOffModeOmitsBindingFromAll(t *testing.T) {
	cfg := config.Defaults()
	cfg.Mode = "off"
	if strings.Contains(All(cfg), "ValidatingAdmissionPolicyBinding") {
		t.Error("off mode must not include a binding (policy stays inert)")
	}
}

func TestGatedServiceAccountAppearsInCEL(t *testing.T) {
	cfg := config.Defaults()
	cfg.GatedServiceAccounts = []string{"system:serviceaccount:argocd:argocd-application-controller"}
	p := Policy(cfg)
	if !strings.Contains(p, "argocd-application-controller") {
		t.Error("gated service account must be carved out of the SA exemption in the CEL")
	}
	// The carve-out must be the AND-not form, not a bare exemption.
	if !strings.Contains(p, "startsWith('system:serviceaccount:') && !(request.userInfo.username in [") {
		t.Error("gated SA must be expressed as: is-SA AND not-in-gated-list")
	}
}

func TestParamStartsInactive(t *testing.T) {
	if !strings.Contains(Param(config.Defaults()), `active: "false"`) {
		t.Error("param must render inactive so applying manifests never freezes on install")
	}
}

func TestStatusSubresourceNotInResourceRules(t *testing.T) {
	// We must never list a /status resource, so status writes are never matched.
	if strings.Contains(Policy(config.Defaults()), "/status") {
		t.Error("resourceRules must not include any /status subresource")
	}
}

func TestClockRBACIsLeastPrivilege(t *testing.T) {
	c := Clock(config.Defaults())
	if !strings.Contains(c, `resourceNames: ["sabbath-freeze"]`) {
		t.Error("clock Role must be scoped to the single param ConfigMap by name")
	}
	if strings.Contains(c, `verbs: ["*"]`) {
		t.Error("clock Role must not use wildcard verbs")
	}
}

func TestWebhookBackendRendersStack(t *testing.T) {
	cfg := config.Defaults()
	cfg.Backend = "webhook"
	cfg.Mode = "enforce"
	out := All(cfg)
	for _, want := range []string{
		"kind: ValidatingWebhookConfiguration",
		"kind: Service\n",
		"name: sabbath-webhook",
		"failurePolicy: Ignore",
		"sideEffects: None",
		`admissionReviewVersions: ["v1"]`,
		"cert-manager.io/inject-ca-from",
		"config.json",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("webhook backend missing %q", want)
		}
	}
	// The clock must still be present: the webhook reads the flag the clock writes.
	if !strings.Contains(out, "name: sabbath-clock") {
		t.Error("webhook backend must still install the clock")
	}
	// The VAP must NOT be present in webhook backend.
	if strings.Contains(out, "kind: ValidatingAdmissionPolicy\n") {
		t.Error("webhook backend must not render a ValidatingAdmissionPolicy")
	}
}

func TestWebhookOffModeOmitsWebhookConfig(t *testing.T) {
	cfg := config.Defaults()
	cfg.Backend = "webhook"
	cfg.Mode = "off"
	if strings.Contains(All(cfg), "ValidatingWebhookConfiguration") {
		t.Error("off mode must not install the webhook configuration")
	}
}

func TestWebhookCertManagerToggle(t *testing.T) {
	cfg := config.Defaults()
	cfg.Backend = "webhook"
	cfg.WebhookCertManager = false
	out := All(cfg)
	if strings.Contains(out, "kind: Certificate") {
		t.Error("cert-manager disabled: no Certificate should render")
	}
	if strings.Contains(out, "cert-manager.io/inject-ca-from") {
		t.Error("cert-manager disabled: no CA-injection annotation")
	}
}
