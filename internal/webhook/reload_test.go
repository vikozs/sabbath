package webhook

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func writePair(t *testing.T, dir string, serial int64, mod time.Time) (string, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: "t"}, NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	kb, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	cf, kf := filepath.Join(dir, "tls.crt"), filepath.Join(dir, "tls.key")
	for f, b := range map[string]*pem.Block{cf: {Type: "CERTIFICATE", Bytes: der}, kf: {Type: "EC PRIVATE KEY", Bytes: kb}} {
		if err := os.WriteFile(f, pem.EncodeToMemory(b), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(f, mod, mod); err != nil {
			t.Fatal(err)
		}
	}
	return cf, kf
}

func TestRenewedCertificateIsServed(t *testing.T) {
	dir := t.TempDir()
	cf, kf := writePair(t, dir, 1, time.Now().Add(-time.Hour))
	r, err := NewCertReloader(cf, kf)
	if err != nil {
		t.Fatal(err)
	}
	serial := func() int64 {
		c, err := r.GetCertificate(nil)
		if err != nil {
			t.Fatal(err)
		}
		x, err := x509.ParseCertificate(c.Certificate[0])
		if err != nil {
			t.Fatal(err)
		}
		return x.SerialNumber.Int64()
	}
	if serial() != 1 {
		t.Error("first certificate")
	}
	writePair(t, dir, 2, time.Now())
	if serial() != 2 {
		t.Error("the renewed certificate must be served without a restart")
	}
	os.Remove(kf)
	if serial() != 2 {
		t.Error("the last good certificate must stay while the files are unreadable")
	}
}

func TestNotReadyUntilTheFlagWasRead(t *testing.T) {
	fail := true
	p := NewPoller(time.Hour, func() (bool, error) {
		if fail {
			return false, errors.New("403")
		}
		return true, nil
	})
	health := func() int {
		w := httptest.NewRecorder()
		(&Handler{State: p}).ServeHTTP(w, httptest.NewRequest("GET", "/healthz", nil))
		return w.Code
	}
	if health() != http.StatusServiceUnavailable {
		t.Error("a webhook that never read the flag must not be ready")
	}
	fail = false
	p.refresh()
	if health() != http.StatusOK || !p.Active() {
		t.Error("ready and active after the first read")
	}
	fail = true
	p.refresh()
	if health() != http.StatusOK || !p.Active() {
		t.Error("a later failure keeps the last known state")
	}
}

func TestWarnModeLeavesAnAuditTrail(t *testing.T) {
	h := &Handler{Cfg: cfg(), Mode: "warn", State: StaticState(true)}
	r := post(t, h, review("UPDATE", "alice", nil, "apps", "deployments", ""))
	if r.AuditAnnotations["freeze"] != "would-deny" {
		t.Errorf("got %v", r.AuditAnnotations)
	}
}

func TestLargeRequestIsStillDecided(t *testing.T) {
	h := &Handler{Cfg: cfg(), Mode: "enforce", State: StaticState(true)}
	body := review("UPDATE", "alice", nil, "apps", "deployments", "")
	body = append(body[:len(body)-1], []byte(`,"pad":"`)...)
	body = append(body, bytes.Repeat([]byte("x"), 4<<20)...)
	body = append(body, []byte(`"}`)...)
	if r := post(t, h, body); r.Allowed {
		t.Error("a 4 MiB request must not bypass the freeze")
	}
}
