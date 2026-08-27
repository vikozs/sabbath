// Package cluster is the only part of sabbath that writes to a cluster. Two
// paths, both dependency-free:
//
//   - Local CLI (install, lift, resume, uninstall, status --cluster): shells out
//     to the user's oc/kubectl, inheriting their kubeconfig, auth and RBAC.
//   - In-cluster controller loop (reconcile --loop --in-cluster): patches the
//     param ConfigMap via the Kubernetes REST API using the pod's service
//     account token, so the controller image needs no kubectl and no client-go.
package cluster

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"strings"
	"time"
)

// ---------- local: kubectl / oc ----------

// Kubectl finds oc first (OpenShift), then kubectl.
func Kubectl() (string, error) {
	for _, c := range []string{"oc", "kubectl"} {
		if p, err := exec.LookPath(c); err == nil {
			return p, nil
		}
	}
	return "", fmt.Errorf("neither oc nor kubectl found on PATH")
}

// Apply pipes manifests into `kubectl apply -f -`.
func Apply(ctx context.Context, manifests string) (string, error) {
	return run(ctx, []string{"apply", "-f", "-"}, manifests)
}

// Delete pipes manifests into `kubectl delete --ignore-not-found -f -`.
func Delete(ctx context.Context, manifests string) (string, error) {
	return run(ctx, []string{"delete", "--ignore-not-found", "-f", "-"}, manifests)
}

// PatchParam merge-patches the param ConfigMap's data via kubectl.
func PatchParam(ctx context.Context, ns, name string, data map[string]string) (string, error) {
	payload, _ := json.Marshal(map[string]any{"data": data})
	return run(ctx, []string{"-n", ns, "patch", "configmap", name, "--type", "merge", "-p", string(payload)}, "")
}

// GetParamActive reads the current active flag via kubectl (for status --cluster).
func GetParamActive(ctx context.Context, ns, name string) (map[string]string, error) {
	out, err := run(ctx, []string{"-n", ns, "get", "configmap", name, "-o", "json"}, "")
	if err != nil {
		return nil, err
	}
	var cm struct {
		Data map[string]string `json:"data"`
	}
	if err := json.Unmarshal([]byte(out), &cm); err != nil {
		return nil, err
	}
	return cm.Data, nil
}

func run(ctx context.Context, args []string, stdin string) (string, error) {
	bin, err := Kubectl()
	if err != nil {
		return "", err
	}
	cmd := exec.CommandContext(ctx, bin, args...)
	if stdin != "" {
		cmd.Stdin = strings.NewReader(stdin)
	}
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	if err := cmd.Run(); err != nil {
		return out.String(), fmt.Errorf("%s %s: %v: %s", bin, strings.Join(args, " "), err, strings.TrimSpace(errb.String()))
	}
	return out.String(), nil
}

// ---------- in-cluster: REST patch via the service account ----------

const saDir = "/var/run/secrets/kubernetes.io/serviceaccount"

// InCluster patches a ConfigMap's data using the pod's service account, with no
// kubectl and no client-go. baseURL/token/caFile default to the in-cluster
// values but are injectable for testing.
type InCluster struct {
	BaseURL string
	Token   string
	client  *http.Client
}

// NewInCluster builds an InCluster client from the standard in-pod locations.
func NewInCluster() (*InCluster, error) {
	host, port := os.Getenv("KUBERNETES_SERVICE_HOST"), os.Getenv("KUBERNETES_SERVICE_PORT")
	if host == "" || port == "" {
		return nil, fmt.Errorf("not running in a cluster (KUBERNETES_SERVICE_HOST unset)")
	}
	token, err := os.ReadFile(saDir + "/token")
	if err != nil {
		return nil, fmt.Errorf("read service account token: %w", err)
	}
	ca, err := os.ReadFile(saDir + "/ca.crt")
	if err != nil {
		return nil, fmt.Errorf("read cluster CA: %w", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(ca) {
		return nil, fmt.Errorf("invalid cluster CA")
	}
	return &InCluster{
		BaseURL: fmt.Sprintf("https://%s:%s", host, port),
		Token:   strings.TrimSpace(string(token)),
		client: &http.Client{
			Timeout:   15 * time.Second,
			Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool}},
		},
	}, nil
}

// GetConfigMapData reads a ConfigMap's data via the in-cluster API.
func (c *InCluster) GetConfigMapData(ctx context.Context, ns, name string) (map[string]string, error) {
	if c.client == nil {
		c.client = &http.Client{Timeout: 15 * time.Second}
	}
	url := fmt.Sprintf("%s/api/v1/namespaces/%s/configmaps/%s", c.BaseURL, ns, name)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	if c.Token != "" {
		req.Header.Set("Authorization", "Bearer "+c.Token)
	}
	resp, err := c.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 2048))
		return nil, fmt.Errorf("get configmap %s/%s: %s: %s", ns, name, resp.Status, strings.TrimSpace(string(b)))
	}
	var cm struct {
		Data map[string]string `json:"data"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&cm); err != nil {
		return nil, err
	}
	return cm.Data, nil
}

// PatchConfigMapData applies a strategic-merge patch to a ConfigMap's data.
func (c *InCluster) PatchConfigMapData(ctx context.Context, ns, name string, data map[string]string) error {
	if c.client == nil {
		c.client = &http.Client{Timeout: 15 * time.Second}
	}
	url := fmt.Sprintf("%s/api/v1/namespaces/%s/configmaps/%s", c.BaseURL, ns, name)
	body, _ := json.Marshal(map[string]any{"data": data})
	req, err := http.NewRequestWithContext(ctx, http.MethodPatch, url, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/merge-patch+json")
	req.Header.Set("Accept", "application/json")
	if c.Token != "" {
		req.Header.Set("Authorization", "Bearer "+c.Token)
	}
	resp, err := c.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 2048))
		return fmt.Errorf("patch configmap %s/%s: %s: %s", ns, name, resp.Status, strings.TrimSpace(string(b)))
	}
	return nil
}
