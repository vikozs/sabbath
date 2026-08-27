// Package render turns a Config into the Kubernetes manifests that enforce the
// freeze. The heart is the ValidatingAdmissionPolicy CEL, whose exemption and
// scope logic is the exact structural mirror of internal/policy.Decide, so the
// preview (`sabbath simulate`) and the real enforcement cannot drift.
//
// Manifests are emitted as YAML text. The binary stays dependency-free (no
// client-go, no third-party YAML), which keeps it a small static binary with no
// version skew against whatever the cluster runs.
package render

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"github.com/vikozs/sabbath/internal/config"
)

// grouped returns gated resources grouped by apiGroup (each sorted) for stable
// resourceRules output.
func grouped(cfg config.Config) [][2]any {
	byGroup := map[string][]string{}
	for _, r := range cfg.GatedResources {
		byGroup[r.Group] = append(byGroup[r.Group], r.Resource)
	}
	groups := make([]string, 0, len(byGroup))
	for g := range byGroup {
		groups = append(groups, g)
	}
	sort.Strings(groups)
	var out [][2]any
	for _, g := range groups {
		res := byGroup[g]
		sort.Strings(res)
		out = append(out, [2]any{g, res})
	}
	return out
}

func celList(items []string) string {
	q := make([]string, len(items))
	for i, s := range items {
		q[i] = "'" + s + "'"
	}
	return "[" + strings.Join(q, ", ") + "]"
}

func quotedList(items []string) string {
	q := make([]string, len(items))
	for i, s := range items {
		q[i] = "\"" + s + "\""
	}
	return "[" + strings.Join(q, ", ") + "]"
}

// subjectNotExemptExpr is the single-line CEL that is true when the subject is
// NOT exempt (and so must be blocked while frozen). Single line on purpose: YAML
// folds it and CEL ignores the whitespace, which avoids all indentation hazards.
func subjectNotExemptExpr(cfg config.Config) string {
	var terms []string
	for _, u := range cfg.ExemptUsers {
		terms = append(terms, fmt.Sprintf("request.userInfo.username == '%s'", u))
	}
	for _, g := range cfg.ExemptGroups {
		terms = append(terms, fmt.Sprintf("'%s' in request.userInfo.groups", g))
	}
	if cfg.ExemptAllServiceAccounts {
		if len(cfg.GatedServiceAccounts) > 0 {
			terms = append(terms, fmt.Sprintf(
				"(request.userInfo.username.startsWith('system:serviceaccount:') && !(request.userInfo.username in %s))",
				celList(cfg.GatedServiceAccounts)))
		} else {
			terms = append(terms, "request.userInfo.username.startsWith('system:serviceaccount:')")
		}
	}
	if cfg.ExemptNodes {
		terms = append(terms,
			"request.userInfo.username.startsWith('system:node:')",
			"'system:nodes' in request.userInfo.groups")
	}
	if len(terms) == 0 {
		return "true"
	}
	return "!(" + strings.Join(terms, " || ") + ")"
}

// Policy renders the ValidatingAdmissionPolicy.
func Policy(cfg config.Config) string {
	var rules strings.Builder
	for _, g := range grouped(cfg) {
		group := g[0].(string)
		res := g[1].([]string)
		fmt.Fprintf(&rules, "      - apiGroups: [%q]\n", group)
		rules.WriteString("        apiVersions: [\"*\"]\n")
		rules.WriteString("        operations: [\"CREATE\", \"UPDATE\", \"DELETE\"]\n")
		fmt.Fprintf(&rules, "        resources: %s\n", celList(res))
	}

	freezeActive := "has(params.data) && 'active' in params.data && params.data['active'] == 'true'"
	notExempt := subjectNotExemptExpr(cfg)
	msg := "'sabbath: change freeze active (' + " +
		"(has(params.data) && 'reason' in params.data ? params.data['reason'] : 'scheduled window')" +
		" + '). Gated changes blocked until ' + " +
		"(has(params.data) && 'until' in params.data ? params.data['until'] : 'the window ends')" +
		" + '. Use the break-glass group or run: sabbath lift --reason <ID>.'"

	return fmt.Sprintf(`apiVersion: admissionregistration.k8s.io/v1
kind: ValidatingAdmissionPolicy
metadata:
  name: %s
  labels:
    app.kubernetes.io/managed-by: sabbath
spec:
  failurePolicy: Ignore
  paramKind:
    apiVersion: v1
    kind: ConfigMap
  matchConstraints:
    matchPolicy: Equivalent
    namespaceSelector:
      matchExpressions:
        - key: kubernetes.io/metadata.name
          operator: NotIn
          values: %s
        - key: sabbath.io/exempt
          operator: NotIn
          values: ["true"]
    resourceRules:
%s  matchConditions:
    - name: freeze-active
      expression: >-
        %s
    - name: subject-not-exempt
      expression: >-
        %s
  validations:
    - expression: "false"
      reason: Forbidden
      messageExpression: >-
        %s
`,
		cfg.PolicyName,
		quotedList(cfg.ExemptNamespaces),
		rules.String(),
		freezeActive,
		notExempt,
		msg,
	)
}

// Binding renders the ValidatingAdmissionPolicyBinding for the mode.
// off -> "" (no binding), warn -> Warn+Audit, enforce -> Deny.
func Binding(cfg config.Config) string {
	var actions string
	switch cfg.Mode {
	case "enforce":
		actions = `["Deny"]`
	case "warn":
		actions = `["Warn", "Audit"]`
	default:
		return ""
	}
	return fmt.Sprintf(`apiVersion: admissionregistration.k8s.io/v1
kind: ValidatingAdmissionPolicyBinding
metadata:
  name: %s-binding
  labels:
    app.kubernetes.io/managed-by: sabbath
spec:
  policyName: %s
  validationActions: %s
  paramRef:
    name: %s
    namespace: %s
    parameterNotFoundAction: Allow
`, cfg.PolicyName, cfg.PolicyName, actions, cfg.ParamName, cfg.Namespace)
}

// Param renders the ConfigMap the clock writes and the policy reads. Rendered
// active:false so applying the manifests never freezes on install.
func Param(cfg config.Config) string {
	return fmt.Sprintf(`apiVersion: v1
kind: ConfigMap
metadata:
  name: %s
  namespace: %s
  labels:
    app.kubernetes.io/managed-by: sabbath
data:
  active: "false"
  reason: "scheduled window"
  until: ""
`, cfg.ParamName, cfg.Namespace)
}

// Namespace renders the holding namespace (itself exempt from the freeze).
func Namespace(cfg config.Config) string {
	return fmt.Sprintf(`apiVersion: v1
kind: Namespace
metadata:
  name: %s
  labels:
    app.kubernetes.io/managed-by: sabbath
    sabbath.io/exempt: "true"
`, cfg.Namespace)
}

// Clock renders the reconciling controller plus least-privilege RBAC (patch only
// the one ConfigMap). It runs the same sabbath binary in `reconcile --loop`.
func Clock(cfg config.Config) string {
	var windowArgs strings.Builder
	for _, w := range cfg.Windows {
		fmt.Fprintf(&windowArgs, "            - --window=%s:%s:%s:%s:%s\n",
			w.Name, w.StartDay, w.StartTime, w.EndDay, w.EndTime)
	}
	return fmt.Sprintf(`apiVersion: v1
kind: ServiceAccount
metadata:
  name: sabbath-clock
  namespace: %[1]s
  labels:
    app.kubernetes.io/managed-by: sabbath
---
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata:
  name: sabbath-clock
  namespace: %[1]s
  labels:
    app.kubernetes.io/managed-by: sabbath
rules:
  - apiGroups: [""]
    resources: ["configmaps"]
    resourceNames: ["%[2]s"]
    verbs: ["get", "patch", "update"]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata:
  name: sabbath-clock
  namespace: %[1]s
  labels:
    app.kubernetes.io/managed-by: sabbath
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: Role
  name: sabbath-clock
subjects:
  - kind: ServiceAccount
    name: sabbath-clock
    namespace: %[1]s
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: sabbath-clock
  namespace: %[1]s
  labels:
    app.kubernetes.io/managed-by: sabbath
    app.kubernetes.io/name: sabbath-clock
spec:
  replicas: 1
  selector:
    matchLabels:
      app.kubernetes.io/name: sabbath-clock
  template:
    metadata:
      labels:
        app.kubernetes.io/name: sabbath-clock
    spec:
      serviceAccountName: sabbath-clock
      securityContext:
        runAsNonRoot: true
        seccompProfile:
          type: RuntimeDefault
      containers:
        - name: clock
          image: %[3]s
          args:
            - reconcile
            - --loop
            - --interval=30s
            - --in-cluster
            - --param-namespace=%[1]s
            - --param-name=%[2]s
            - --timezone=%[4]s
%[5]s          resources:
            requests:
              cpu: 10m
              memory: 32Mi
            limits:
              cpu: 100m
              memory: 64Mi
          securityContext:
            allowPrivilegeEscalation: false
            readOnlyRootFilesystem: true
            capabilities:
              drop: ["ALL"]
`, cfg.Namespace, cfg.ParamName, cfg.Image, cfg.Timezone, windowArgs.String())
}

// resourceRulesYAML renders the shared resourceRules block (used by both the VAP
// and the webhook), indented to `indent` spaces for the list items.
func resourceRulesYAML(cfg config.Config, indent string) string {
	var b strings.Builder
	for _, g := range grouped(cfg) {
		group := g[0].(string)
		res := g[1].([]string)
		fmt.Fprintf(&b, "%s- apiGroups: [%q]\n", indent, group)
		fmt.Fprintf(&b, "%s  apiVersions: [\"*\"]\n", indent)
		fmt.Fprintf(&b, "%s  operations: [\"CREATE\", \"UPDATE\", \"DELETE\"]\n", indent)
		fmt.Fprintf(&b, "%s  resources: %s\n", indent, celList(res))
	}
	return b.String()
}

// ConfigMapJSON renders the sabbath-config ConfigMap the webhook mounts, holding
// the policy config (exemptions, gated resources, mode) as JSON.
func ConfigMapJSON(cfg config.Config) string {
	// Marshal a trimmed copy: the webhook only needs policy inputs + mode.
	trimmed := cfg
	trimmed.Image = ""
	b, _ := json.MarshalIndent(trimmed, "    ", "  ")
	return fmt.Sprintf(`apiVersion: v1
kind: ConfigMap
metadata:
  name: sabbath-config
  namespace: %s
  labels:
    app.kubernetes.io/managed-by: sabbath
data:
  config.json: |
    %s
`, cfg.Namespace, string(b))
}

// WebhookCert renders a cert-manager self-signed Issuer + Certificate that
// provisions the webhook serving Secret, plus enables CA injection.
func WebhookCert(cfg config.Config) string {
	return fmt.Sprintf(`apiVersion: cert-manager.io/v1
kind: Issuer
metadata:
  name: sabbath-selfsigned
  namespace: %[1]s
  labels:
    app.kubernetes.io/managed-by: sabbath
spec:
  selfSigned: {}
---
apiVersion: cert-manager.io/v1
kind: Certificate
metadata:
  name: sabbath-webhook-cert
  namespace: %[1]s
  labels:
    app.kubernetes.io/managed-by: sabbath
spec:
  secretName: sabbath-webhook-cert
  duration: 8760h
  renewBefore: 720h
  issuerRef:
    name: sabbath-selfsigned
    kind: Issuer
  dnsNames:
    - sabbath-webhook.%[1]s.svc
    - sabbath-webhook.%[1]s.svc.cluster.local
`, cfg.Namespace)
}

// Webhook renders the validating-webhook backend: ServiceAccount, RBAC to read
// the param, the serving Deployment + Service, and the
// ValidatingWebhookConfiguration. failurePolicy is Ignore so a webhook outage
// cannot block changes (a webhook, unlike the VAP, is in the request path).
func Webhook(cfg config.Config) string {
	caInject := ""
	if cfg.WebhookCertManager {
		caInject = fmt.Sprintf("\n  annotations:\n    cert-manager.io/inject-ca-from: %s/sabbath-webhook-cert", cfg.Namespace)
	}
	var actions string // webhook honours mode inside the handler; config drives it.
	_ = actions

	sa := fmt.Sprintf(`apiVersion: v1
kind: ServiceAccount
metadata:
  name: sabbath-webhook
  namespace: %[1]s
  labels:
    app.kubernetes.io/managed-by: sabbath
---
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata:
  name: sabbath-webhook
  namespace: %[1]s
  labels:
    app.kubernetes.io/managed-by: sabbath
rules:
  - apiGroups: [""]
    resources: ["configmaps"]
    resourceNames: ["%[2]s", "sabbath-config"]
    verbs: ["get", "watch", "list"]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata:
  name: sabbath-webhook
  namespace: %[1]s
  labels:
    app.kubernetes.io/managed-by: sabbath
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: Role
  name: sabbath-webhook
subjects:
  - kind: ServiceAccount
    name: sabbath-webhook
    namespace: %[1]s
`, cfg.Namespace, cfg.ParamName)

	dep := fmt.Sprintf(`apiVersion: apps/v1
kind: Deployment
metadata:
  name: sabbath-webhook
  namespace: %[1]s
  labels:
    app.kubernetes.io/managed-by: sabbath
    app.kubernetes.io/name: sabbath-webhook
spec:
  replicas: 2
  selector:
    matchLabels:
      app.kubernetes.io/name: sabbath-webhook
  template:
    metadata:
      labels:
        app.kubernetes.io/name: sabbath-webhook
    spec:
      serviceAccountName: sabbath-webhook
      securityContext:
        runAsNonRoot: true
        seccompProfile:
          type: RuntimeDefault
      containers:
        - name: webhook
          image: %[3]s
          args:
            - webhook
            - --serve
            - --addr=:8443
            - --tls-cert=/tls/tls.crt
            - --tls-key=/tls/tls.key
            - --in-cluster
            - --config=/etc/sabbath/config.json
            - --param-namespace=%[1]s
            - --param-name=%[2]s
          ports:
            - containerPort: 8443
          readinessProbe:
            httpGet: { path: /healthz, port: 8443, scheme: HTTPS }
            initialDelaySeconds: 2
            periodSeconds: 10
          volumeMounts:
            - name: tls
              mountPath: /tls
              readOnly: true
            - name: config
              mountPath: /etc/sabbath
              readOnly: true
          resources:
            requests:
              cpu: 10m
              memory: 32Mi
            limits:
              cpu: 200m
              memory: 96Mi
          securityContext:
            allowPrivilegeEscalation: false
            readOnlyRootFilesystem: true
            capabilities:
              drop: ["ALL"]
      volumes:
        - name: tls
          secret:
            secretName: sabbath-webhook-cert
        - name: config
          configMap:
            name: sabbath-config
---
apiVersion: v1
kind: Service
metadata:
  name: sabbath-webhook
  namespace: %[1]s
  labels:
    app.kubernetes.io/managed-by: sabbath
spec:
  selector:
    app.kubernetes.io/name: sabbath-webhook
  ports:
    - port: 443
      targetPort: 8443
`, cfg.Namespace, cfg.ParamName, cfg.Image)

	whc := fmt.Sprintf(`apiVersion: admissionregistration.k8s.io/v1
kind: ValidatingWebhookConfiguration
metadata:
  name: %[1]s
  labels:
    app.kubernetes.io/managed-by: sabbath%[2]s
webhooks:
  - name: freeze.sabbath.io
    admissionReviewVersions: ["v1"]
    sideEffects: None
    failurePolicy: Ignore
    timeoutSeconds: 5
    matchPolicy: Equivalent
    namespaceSelector:
      matchExpressions:
        - key: kubernetes.io/metadata.name
          operator: NotIn
          values: %[3]s
        - key: sabbath.io/exempt
          operator: NotIn
          values: ["true"]
    rules:
%[4]s    clientConfig:
      service:
        name: sabbath-webhook
        namespace: %[5]s
        path: /validate
        port: 443
`, cfg.PolicyName, caInject, quotedList(cfg.ExemptNamespaces), resourceRulesYAML(cfg, "      "), cfg.Namespace)

	parts := []string{sa, dep}
	if cfg.WebhookCertManager {
		parts = append(parts, WebhookCert(cfg))
	}
	parts = append(parts, whc)
	return strings.Join(parts, "---\n")
}

// All renders the full manifest set in apply order for the chosen backend.
// Mode "off" omits the enforcing object (policy/webhook stays uninstalled).
func All(cfg config.Config) string {
	if cfg.Backend == "webhook" {
		parts := []string{Namespace(cfg), Param(cfg), ConfigMapJSON(cfg), Clock(cfg)}
		if cfg.Mode != "off" {
			parts = append(parts, Webhook(cfg))
		}
		return strings.Join(parts, "---\n")
	}
	parts := []string{Namespace(cfg), Param(cfg), Clock(cfg), Policy(cfg)}
	if b := Binding(cfg); b != "" {
		parts = append(parts, b)
	}
	return strings.Join(parts, "---\n")
}
