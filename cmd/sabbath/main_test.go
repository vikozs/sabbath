package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/vikozs/sabbath/internal/cluster"
	"github.com/vikozs/sabbath/internal/schedule"
)

// fakeKubectl puts a stub first on PATH. It logs its arguments, stores what
// `apply` gets, and answers `get configmap` with the given JSON.
func fakeKubectl(t *testing.T, param string) (calls func() string, applied func() string) {
	t.Helper()
	dir := t.TempDir()
	script := `#!/bin/sh
printf '%s\n' "$*" >> "` + dir + `/calls"
case " $* " in
  *" apply "*) /bin/cat > "` + dir + `/applied" ;;
  *" get "*) /bin/cat "` + dir + `/param" ;;
  *cert-manager*) echo "error: the server doesn't have a resource type \"x\"" >&2; exit 1 ;;
esac
`
	for name, body := range map[string]string{"oc": script, "param": param} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", dir)
	read := func(name string) func() string {
		return func() string { b, _ := os.ReadFile(filepath.Join(dir, name)); return string(b) }
	}
	return read("calls"), read("applied")
}

const liveParam = `{"metadata":{"resourceVersion":"7"},"data":{"active":"true","timezone":"America/New_York"}}`

func TestUninstallKeepsNamespaceAndRemovesBothBackends(t *testing.T) {
	calls, _ := fakeKubectl(t, "")
	if rc := cmdUninstall([]string{"--namespace", "platform-tools"}); rc != 0 {
		t.Fatalf("exit code %d", rc)
	}
	got := calls()
	for _, l := range strings.Split(got, "\n") {
		if strings.Contains(l, "delete namespace") || strings.Contains(l, "delete -f") || strings.Contains(l, "-f -") {
			t.Errorf("must delete only its own objects by name: %s", l)
		}
	}
	for _, want := range []string{
		"validatingadmissionpolicybindings", "validatingwebhookconfigurations",
		"-n platform-tools delete deployments.apps --ignore-not-found sabbath-clock",
		"-n platform-tools delete deployments.apps --ignore-not-found sabbath-webhook",
		"sabbath-freeze sabbath-config",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in:\n%s", want, got)
		}
	}
}

func TestUninstallDeletesNamespaceOnlyWhenAsked(t *testing.T) {
	calls, _ := fakeKubectl(t, "")
	if rc := cmdUninstall([]string{"--delete-namespace"}); rc != 0 {
		t.Fatalf("exit code %d", rc)
	}
	if !strings.Contains(calls(), "delete namespaces --ignore-not-found sabbath-system") {
		t.Errorf("namespace not deleted:\n%s", calls())
	}
}

func TestInstallOffRemovesTheBinding(t *testing.T) {
	calls, _ := fakeKubectl(t, liveParam)
	if rc := cmdInstall([]string{"--mode", "off"}); rc != 0 {
		t.Fatalf("exit code %d", rc)
	}
	for _, want := range []string{"delete validatingadmissionpolicybindings", "delete validatingwebhookconfigurations"} {
		if !strings.Contains(calls(), want) {
			t.Errorf("mode off must remove what enforces, missing %q in:\n%s", want, calls())
		}
	}
}

func TestInstallBackendSwitchRemovesTheOther(t *testing.T) {
	calls, _ := fakeKubectl(t, liveParam)
	if rc := cmdInstall([]string{"--backend", "webhook"}); rc != 0 {
		t.Fatalf("exit code %d", rc)
	}
	if !strings.Contains(calls(), "delete validatingadmissionpolicybindings") || strings.Contains(calls(), "delete validatingwebhookconfigurations") {
		t.Errorf("webhook install must remove the policies and keep the webhook:\n%s", calls())
	}
}

func TestInstallKeepsALiveParam(t *testing.T) {
	_, applied := fakeKubectl(t, liveParam)
	if rc := cmdInstall(nil); rc != 0 {
		t.Fatalf("exit code %d", rc)
	}
	if strings.Contains(applied(), `active: "false"`) {
		t.Error("a reinstall must not reset a running freeze")
	}
	_, applied = fakeKubectl(t, "")
	if rc := cmdInstall(nil); rc != 0 {
		t.Fatalf("exit code %d", rc)
	}
	if !strings.Contains(applied(), `active: "false"`) {
		t.Error("the first install must create the param, inactive")
	}
}

func TestLiftUsesTheTimezoneOfTheInstallation(t *testing.T) {
	calls, _ := fakeKubectl(t, liveParam)
	if rc := cmdLift([]string{"--reason", "INC-1", "--until", "22:00"}); rc != 0 {
		t.Fatalf("exit code %d", rc)
	}
	ny, _ := time.LoadLocation("America/New_York")
	want, _ := parseAt("22:00", ny)
	if !strings.Contains(calls(), want.UTC().Format(time.RFC3339)) {
		t.Errorf("want 22:00 New York (%s) in:\n%s", want.UTC().Format(time.RFC3339), calls())
	}
}

func TestLiftRefusesThePast(t *testing.T) {
	calls, _ := fakeKubectl(t, liveParam)
	if rc := cmdLift([]string{"--reason", "INC-1", "--until", "2024-01-01 22:00"}); rc == 0 {
		t.Error("a lift that is already over must fail")
	}
	if strings.Contains(calls(), "patch") {
		t.Error("nothing may be written")
	}
}

func TestParseAtIsStrict(t *testing.T) {
	for _, s := range []string{"10:30pm", "25:00", "Fri 18:00x", "Fri 24:00", ""} {
		if got, err := parseAt(s, time.UTC); err == nil {
			t.Errorf("parseAt(%q) = %s, want an error", s, got)
		}
	}
	for _, s := range []string{"22:30", "Fri 18:00", "2026-08-14 18:00", "2026-08-14T18:00:00Z"} {
		if _, err := parseAt(s, time.UTC); err != nil {
			t.Errorf("parseAt(%q): %v", s, err)
		}
	}
}

func TestWebhookNeedsBothTLSFiles(t *testing.T) {
	if rc := cmdWebhook([]string{"--serve", "--tls-cert", "/nonexistent"}); rc == 0 {
		t.Error("a certificate without a key must fail instead of serving plain HTTP")
	}
}

func testSchedule(t *testing.T) *schedule.Schedule {
	t.Helper()
	w, err := schedule.NewWindow("weekend", "fri", "16:00", "mon", "06:00")
	if err != nil {
		t.Fatal(err)
	}
	s, err := schedule.Load("UTC", []schedule.Window{w}, nil)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

var saturday = time.Date(2026, 8, 15, 12, 0, 0, 0, time.UTC)

func TestReconcileWritesNothingWhenTheReadFails(t *testing.T) {
	err := reconcile(context.Background(), testSchedule(t), saturday,
		func(context.Context) (*cluster.Param, error) { return nil, errors.New("timeout") },
		func(context.Context, map[string]string, string) error {
			t.Error("a write without a read would erase an active lift")
			return nil
		})
	if err == nil {
		t.Error("the read error must be reported")
	}
}

func TestReconcileReadsAgainOnConflict(t *testing.T) {
	lift := map[string]string{"override": "off", "overrideUntil": saturday.Add(time.Hour).Format(time.RFC3339)}
	reads := 0
	var written map[string]string
	err := reconcile(context.Background(), testSchedule(t), saturday,
		func(context.Context) (*cluster.Param, error) {
			reads++
			if reads == 1 {
				return &cluster.Param{ResourceVersion: "1"}, nil
			}
			return &cluster.Param{Data: lift, ResourceVersion: "2"}, nil
		},
		func(_ context.Context, d map[string]string, rv string) error {
			if rv == "1" {
				return errors.New("patch configmap: 409 Conflict: changed")
			}
			written = d
			return nil
		})
	if err != nil {
		t.Fatal(err)
	}
	if written["active"] != "false" || written["override"] != "off" {
		t.Errorf("a lift that lands between read and write must survive, wrote %v", written)
	}
}
