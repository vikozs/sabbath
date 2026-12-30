package config

import (
	"os"
	"path/filepath"
	"testing"
)

func load(t *testing.T, body string) (Config, error) {
	t.Helper()
	p := filepath.Join(t.TempDir(), "c.json")
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return Load(p)
}

func TestListEntriesDoNotInheritDefaults(t *testing.T) {
	c, err := load(t, `{"gatedResources":[{"resource":"secrets"}]}`)
	if err != nil {
		t.Fatal(err)
	}
	if len(c.GatedResources) != 1 || c.GatedResources[0].Group != "" {
		t.Errorf("got %+v, want the core secrets resource only", c.GatedResources)
	}
	if len(c.Windows) != 1 || c.Windows[0].Name != "weekend" {
		t.Errorf("a list missing in the file must keep its default, got %+v", c.Windows)
	}
	if _, err := load(t, `{"windows":[{"name":"w","startDay":"sat","startTime":"10:00","endDay":"sun"}]}`); err == nil {
		t.Error("a window without endTime must be an error")
	}
}

func TestValidateRejectsWhatTheClusterWould(t *testing.T) {
	for _, body := range []string{
		`{"gatedResources":[]}`,
		`{"gatedResources":[{"group":"apps"}]}`,
		`{"namespace":"Bad Name"}`,
		`{"windows":[{"name":"release:q3","startDay":"sat","startTime":"10:00","endDay":"sun","endTime":"10:00"}]}`,
	} {
		if _, err := load(t, body); err == nil {
			t.Errorf("%s must be rejected", body)
		}
	}
}
