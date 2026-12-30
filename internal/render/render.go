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
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"github.com/vikozs/sabbath/internal/config"
	"github.com/vikozs/sabbath/internal/policy"
)

// isNamespaces reports whether r is the core Namespace resource. It is gated by
// a rule of its own, without the exempt-label selector: for an UPDATE the API
// server looks at the new labels, so a selector would let the request that adds
// the label exempt itself.
func isNamespaces(r config.ResourceSpec) bool {
	return r.Group == "" && r.Resource == "namespaces"
}

// split separates the gated resources into the regular ones and Namespaces.
func split(cfg config.Config) (regular []config.ResourceSpec, namespaces bool) {
	for _, r := range cfg.GatedResources {
		if isNamespaces(r) {
			namespaces = true
			continue
		}
		regular = append(regular, r)
	}
	return regular, namespaces
}

// grouped returns gated resources grouped by apiGroup (each sorted) for stable
// resourceRules output.
func grouped(specs []config.ResourceSpec) [][2]any {
	byGroup := map[string][]string{}
	for _, r := range specs {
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

// celString quotes s as a CEL string literal, so a name such as CORP\alice or
// o'brien-team means the same in the policy as in the configuration.
func celString(s string) string {
	var b strings.Builder
	b.WriteByte('\'')
	for _, r := range s {
		switch {
		case r == '\\' || r == '\'':
			b.WriteByte('\\')
			b.WriteRune(r)
		case r < 0x20 || r == 0x7f:
			fmt.Fprintf(&b, "\\u%04x", r)
		default:
			b.WriteRune(r)
		}
	}
	b.WriteByte('\'')
	return b.String()
}

// yamlString quotes s as a YAML double-quoted scalar (a JSON string is one).
func yamlString(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}

func celList(items []string) string {
	q := make([]string, len(items))
	for i, s := range items {
		q[i] = celString(s)
	}
	return "[" + strings.Join(q, ", ") + "]"
}

func quotedList(items []string) string {
	q := make([]string, len(items))
	for i, s := range items {
		q[i] = yamlString(s)
	}
	return "[" + strings.Join(q, ", ") + "]"
}

// subjectNotExemptExpr is the single-line CEL that is true when the subject is
// NOT exempt (and so must be blocked while frozen). Single line on purpose: YAML
// folds it and CEL ignores the whitespace, which avoids all indentation hazards.
func subjectNotExemptExpr(cfg config.Config) string {
	var terms []string
	for _, u := range cfg.ExemptUsers {
		terms = append(terms, "request.userInfo.username == "+celString(u))
	}
	for _, g := range cfg.ExemptGroups {
		terms = append(terms, celString(g)+" in request.userInfo.groups")
	}
	if cfg.ExemptAllServiceAccounts {
		terms = append(terms, "request.userInfo.username.startsWith('system:serviceaccount:')")
	}
	if cfg.ExemptNodes {
		terms = append(terms,
			"request.userInfo.username.startsWith('system:node:')",
			"'system:nodes' in request.userInfo.groups")
	}
	if cfg.ExemptSystemComponents {
		terms = append(terms, "request.userInfo.username in "+celList(policy.SystemComponentUsers))
	}
	if len(terms) == 0 {
		return "true"
	}
	notExempt := "!(" + strings.Join(terms, " || ") + ")"
	// An explicitly gated service account wins over every exemption, as in
	// policy.Decide.
	if len(cfg.GatedServiceAccounts) > 0 {
		return "request.userInfo.username in " + celList(cfg.GatedServiceAccounts) + " || " + notExempt
	}
	return notExempt
}

// selectorYAML renders the namespaceSelector (indented by indent spaces), or ""
// when it would select everything: Kubernetes rejects an empty values list.
func selectorYAML(cfg config.Config, honourLabel bool, indent string) string {
	var b strings.Builder
	if len(cfg.ExemptNamespaces) > 0 {
		fmt.Fprintf(&b, "%s    - key: kubernetes.io/metadata.name\n", indent)
		fmt.Fprintf(&b, "%s      operator: NotIn\n", indent)
		fmt.Fprintf(&b, "%s      values: %s\n", indent, quotedList(cfg.ExemptNamespaces))
	}
	if honourLabel {
		fmt.Fprintf(&b, "%s    - key: sabbath.io/exempt\n", indent)
		fmt.Fprintf(&b, "%s      operator: NotIn\n", indent)
		fmt.Fprintf(&b, "%s      values: [\"true\"]\n", indent)
	}
	if b.Len() == 0 {
		return ""
	}
	return indent + "namespaceSelector:\n" + indent + "  matchExpressions:\n" + b.String()
}

// namespacesSpec is the rule for Namespace objects themselves.
var namespacesSpec = []config.ResourceSpec{{Group: "", Resource: "namespaces"}}

// NamespacesPolicyName is the name of the second policy, for Namespace objects.
func NamespacesPolicyName(cfg config.Config) string { return cfg.PolicyName + "-namespaces" }

// Policy renders the ValidatingAdmissionPolicy, and a second one for Namespace
// objects when those are gated (see isNamespaces).
func Policy(cfg config.Config) string {
	regular, namespaces := split(cfg)
	var parts []string
	if len(regular) > 0 {
		parts = append(parts, policyYAML(cfg, cfg.PolicyName, regular, true))
	}
	if namespaces {
		parts = append(parts, policyYAML(cfg, NamespacesPolicyName(cfg), namespacesSpec, false))
	}
	return strings.Join(parts, "---\n")
}

func policyYAML(cfg config.Config, name string, specs []config.ResourceSpec, honourLabel bool) string {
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
%s    resourceRules:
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
		name,
		selectorYAML(cfg, honourLabel, "    "),
		resourceRulesYAML(specs, "      "),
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
	regular, namespaces := split(cfg)
	var parts []string
	if len(regular) > 0 {
		parts = append(parts, bindingYAML(cfg, cfg.PolicyName, actions))
	}
	if namespaces {
		parts = append(parts, bindingYAML(cfg, NamespacesPolicyName(cfg), actions))
	}
	return strings.Join(parts, "---\n")
}

func bindingYAML(cfg config.Config, name, actions string) string {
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
`, name, name, actions, cfg.ParamName, cfg.Namespace)
}

// Param renders the ConfigMap the clock writes and the policy reads. Rendered
// active:false so applying the manifests never freezes on install. An existing
// param is left alone by `sabbath install`, or a reinstall would end a freeze.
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
  timezone: %s
`, cfg.ParamName, cfg.Namespace, yamlString(cfg.Timezone))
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
		fmt.Fprintf(&windowArgs, "            - %s\n", yamlString(fmt.Sprintf("--window=%s:%s:%s:%s:%s",
			w.Name, w.StartDay, w.StartTime, w.EndDay, w.EndTime)))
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
func resourceRulesYAML(specs []config.ResourceSpec, indent string) string {
	var b strings.Builder
	for _, g := range grouped(specs) {
		group := g[0].(string)
		res := g[1].([]string)
		fmt.Fprintf(&b, "%s- apiGroups: [%q]\n", indent, group)
		fmt.Fprintf(&b, "%s  apiVersions: [\"*\"]\n", indent)
		fmt.Fprintf(&b, "%s  operations: [\"CREATE\", \"UPDATE\", \"DELETE\"]\n", indent)
		fmt.Fprintf(&b, "%s  resources: %s\n", indent, quotedList(res))
	}
	return b.String()
}

// webhookConfigJSON is the content of config.json. Trimmed: the webhook only
// needs policy inputs + mode.
func webhookConfigJSON(cfg config.Config) string {
	trimmed := cfg
	trimmed.Image = ""
	b, _ := json.MarshalIndent(trimmed, "    ", "  ")
	return string(b)
}

// ConfigMapJSON renders the sabbath-config ConfigMap the webhook mounts, holding
// the policy config (exemptions, gated resources, mode) as JSON.
func ConfigMapJSON(cfg config.Config) string {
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
`, cfg.Namespace, webhookConfigJSON(cfg))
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
      annotations:
        # The webhook reads its config at start: a changed mode or exemption has
        # to roll the pods.
        sabbath.io/config-checksum: "%[4]x"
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
`, cfg.Namespace, cfg.ParamName, cfg.Image, sha256.Sum256([]byte(webhookConfigJSON(cfg))))

	whc := fmt.Sprintf(`apiVersion: admissionregistration.k8s.io/v1
kind: ValidatingWebhookConfiguration
metadata:
  name: %[1]s
  labels:
    app.kubernetes.io/managed-by: sabbath%[2]s
webhooks:
%[3]s`, cfg.PolicyName, caInject, webhookEntries(cfg))

	parts := []string{sa, dep}
	if cfg.WebhookCertManager {
		parts = append(parts, WebhookCert(cfg))
	}
	parts = append(parts, whc)
	return strings.Join(parts, "---\n")
}

// webhookEntries renders the webhooks list: the regular resources, and Namespace
// objects separately (see isNamespaces).
func webhookEntries(cfg config.Config) string {
	entry := func(name string, specs []config.ResourceSpec, honourLabel bool) string {
		return fmt.Sprintf(`  - name: %s
    admissionReviewVersions: ["v1"]
    sideEffects: None
    failurePolicy: Ignore
    timeoutSeconds: 5
    matchPolicy: Equivalent
%s    rules:
%s    clientConfig:
      service:
        name: sabbath-webhook
        namespace: %s
        path: /validate
        port: 443
`, name, selectorYAML(cfg, honourLabel, "    "), resourceRulesYAML(specs, "      "), cfg.Namespace)
	}
	regular, namespaces := split(cfg)
	out := ""
	if len(regular) > 0 {
		out += entry("freeze.sabbath.io", regular, true)
	}
	if namespaces {
		out += entry("namespaces.freeze.sabbath.io", namespacesSpec, false)
	}
	return out
}

// Object names one kind of object sabbath creates, for deletion.
type Object struct {
	Type      string // plural resource, with its API group
	Namespace string // "" for cluster-scoped
	Names     []string
}

func enforcingVAP(cfg config.Config) []Object {
	return []Object{{Type: "validatingadmissionpolicybindings.admissionregistration.k8s.io",
		Names: []string{cfg.PolicyName + "-binding", NamespacesPolicyName(cfg) + "-binding"}}}
}

func policiesVAP(cfg config.Config) []Object {
	return []Object{{Type: "validatingadmissionpolicies.admissionregistration.k8s.io",
		Names: []string{cfg.PolicyName, NamespacesPolicyName(cfg)}}}
}

func webhookObjects(cfg config.Config) []Object {
	ns := cfg.Namespace
	return []Object{
		// First, so the API server stops calling a service that is going away.
		{Type: "validatingwebhookconfigurations.admissionregistration.k8s.io", Names: []string{cfg.PolicyName}},
		{Type: "deployments.apps", Namespace: ns, Names: []string{"sabbath-webhook"}},
		{Type: "services", Namespace: ns, Names: []string{"sabbath-webhook"}},
		{Type: "rolebindings.rbac.authorization.k8s.io", Namespace: ns, Names: []string{"sabbath-webhook"}},
		{Type: "roles.rbac.authorization.k8s.io", Namespace: ns, Names: []string{"sabbath-webhook"}},
		{Type: "serviceaccounts", Namespace: ns, Names: []string{"sabbath-webhook"}},
		{Type: "certificates.cert-manager.io", Namespace: ns, Names: []string{"sabbath-webhook-cert"}},
		{Type: "issuers.cert-manager.io", Namespace: ns, Names: []string{"sabbath-selfsigned"}},
	}
}

// Stale lists the objects that must not exist after installing cfg: `kubectl
// apply` never removes what an earlier mode or backend left behind.
func Stale(cfg config.Config) []Object {
	config := Object{Type: "configmaps", Namespace: cfg.Namespace, Names: []string{"sabbath-config"}}
	if cfg.Backend == "webhook" {
		out := append(enforcingVAP(cfg), policiesVAP(cfg)...)
		if cfg.Mode == "off" {
			out = append(webhookObjects(cfg), out...)
		}
		return out
	}
	out := append(webhookObjects(cfg), config)
	if cfg.Mode == "off" {
		return append(enforcingVAP(cfg), out...)
	}
	// The policy a changed gatedResources no longer renders.
	regular, namespaces := split(cfg)
	var gone []string
	if len(regular) == 0 {
		gone = append(gone, cfg.PolicyName)
	}
	if !namespaces {
		gone = append(gone, NamespacesPolicyName(cfg))
	}
	if len(gone) > 0 {
		bindings := make([]string, len(gone))
		for i, n := range gone {
			bindings[i] = n + "-binding"
		}
		out = append([]Object{
			{Type: "validatingadmissionpolicybindings.admissionregistration.k8s.io", Names: bindings},
			{Type: "validatingadmissionpolicies.admissionregistration.k8s.io", Names: gone},
		}, out...)
	}
	return out
}

// Owned lists everything sabbath creates, for either backend and any mode, except
// the namespace: install may have been pointed at one that already existed, and
// deleting it would take everything else in it along.
func Owned(cfg config.Config) []Object {
	ns := cfg.Namespace
	out := append(enforcingVAP(cfg), policiesVAP(cfg)...)
	out = append(out, webhookObjects(cfg)...)
	return append(out,
		Object{Type: "deployments.apps", Namespace: ns, Names: []string{"sabbath-clock"}},
		Object{Type: "rolebindings.rbac.authorization.k8s.io", Namespace: ns, Names: []string{"sabbath-clock"}},
		Object{Type: "roles.rbac.authorization.k8s.io", Namespace: ns, Names: []string{"sabbath-clock"}},
		Object{Type: "serviceaccounts", Namespace: ns, Names: []string{"sabbath-clock"}},
		Object{Type: "configmaps", Namespace: ns, Names: []string{cfg.ParamName, "sabbath-config"}},
	)
}

// All renders the full manifest set in apply order for the chosen backend.
// Mode "off" omits the enforcing object (policy/webhook stays uninstalled).
func All(cfg config.Config) string { return manifests(cfg, true) }

// Update is All without the param, for an installation that already has one: the
// live value belongs to the clock.
func Update(cfg config.Config) string { return manifests(cfg, false) }

func manifests(cfg config.Config, param bool) string {
	parts := []string{Namespace(cfg)}
	if param {
		parts = append(parts, Param(cfg))
	}
	if cfg.Backend == "webhook" {
		parts = append(parts, ConfigMapJSON(cfg), Clock(cfg))
		if cfg.Mode != "off" {
			parts = append(parts, Webhook(cfg))
		}
		return strings.Join(parts, "---\n")
	}
	parts = append(parts, Clock(cfg), Policy(cfg))
	if b := Binding(cfg); b != "" {
		parts = append(parts, b)
	}
	return strings.Join(parts, "---\n")
}
