package cluster

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestInClusterPatchRequestShape(t *testing.T) {
	var gotMethod, gotPath, gotCT, gotAuth string
	var gotBody map[string]any

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotMethod = r.Method
		gotPath = r.URL.Path
		gotCT = r.Header.Get("Content-Type")
		gotAuth = r.Header.Get("Authorization")
		b, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(b, &gotBody)
		w.WriteHeader(200)
		w.Write([]byte(`{"kind":"ConfigMap"}`))
	}))
	defer srv.Close()

	c := &InCluster{BaseURL: srv.URL, Token: "tok123"}
	err := c.PatchConfigMapData(context.Background(), "sabbath-system", "sabbath-freeze",
		map[string]string{"active": "true", "until": "2026-08-17 06:00"})
	if err != nil {
		t.Fatalf("patch: %v", err)
	}
	if gotMethod != http.MethodPatch {
		t.Errorf("method = %s, want PATCH", gotMethod)
	}
	if gotPath != "/api/v1/namespaces/sabbath-system/configmaps/sabbath-freeze" {
		t.Errorf("path = %s", gotPath)
	}
	if gotCT != "application/merge-patch+json" {
		t.Errorf("content-type = %s", gotCT)
	}
	if gotAuth != "Bearer tok123" {
		t.Errorf("auth = %s", gotAuth)
	}
	data, _ := gotBody["data"].(map[string]any)
	if data["active"] != "true" {
		t.Errorf("body data.active = %v, want true", data["active"])
	}
}

func TestInClusterPatchSurfacesError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(403)
		w.Write([]byte(`{"message":"forbidden"}`))
	}))
	defer srv.Close()
	c := &InCluster{BaseURL: srv.URL, Token: "x"}
	if err := c.PatchConfigMapData(context.Background(), "ns", "n", map[string]string{"active": "true"}); err == nil {
		t.Error("expected error on 403")
	}
}
