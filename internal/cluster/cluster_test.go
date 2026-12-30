package cluster

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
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
		map[string]string{"active": "true", "until": "2026-08-17 06:00"}, "")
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
	if err := c.PatchConfigMapData(context.Background(), "ns", "n", map[string]string{"active": "true"}, ""); err == nil {
		t.Error("expected error on 403")
	}
}

func TestInClusterReadsTheTokenEveryTime(t *testing.T) {
	var auth []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth = append(auth, r.Header.Get("Authorization"))
		w.Write([]byte(`{"metadata":{"resourceVersion":"42"},"data":{"active":"true"}}`))
	}))
	defer srv.Close()
	file := filepath.Join(t.TempDir(), "token")
	c := &InCluster{BaseURL: srv.URL, TokenFile: file}
	for _, tok := range []string{"old", "new"} {
		if err := os.WriteFile(file, []byte(tok+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		p, err := c.GetParam(context.Background(), "ns", "n")
		if err != nil {
			t.Fatal(err)
		}
		if p.ResourceVersion != "42" || p.Data["active"] != "true" {
			t.Errorf("got %+v", p)
		}
	}
	if len(auth) != 2 || auth[0] != "Bearer old" || auth[1] != "Bearer new" {
		t.Errorf("a rotated token must be used, got %v", auth)
	}
}

func TestPatchIsConditional(t *testing.T) {
	if got := string(patchBody(map[string]string{"a": "b"}, "7")); got != `{"data":{"a":"b"},"metadata":{"resourceVersion":"7"}}` {
		t.Errorf("got %s", got)
	}
}
