package helper

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"
)

// An expired self-signed console certificate still passes the probe (it
// is pinned by key and never renewed); the probe sends the probe key.
func TestProbeConsoleExpiredCert(t *testing.T) {
	data := t.TempDir()
	priv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(7), Subject: pkix.Name{CommonName: "PassZit server"},
		NotBefore: time.Now().AddDate(-6, 0, 0), NotAfter: time.Now().AddDate(-1, 0, 0),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames: []string{"localhost"}}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	_ = os.MkdirAll(filepath.Join(data, "tls"), 0o700)
	_ = os.WriteFile(filepath.Join(data, "tls", "console.crt"), certPEM, 0o600)
	var gotKey atomic.Value
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotKey.Store(r.Header.Get(ProbeHeader))
	}))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: priv}}, MinVersion: tls.VersionTLS12}
	srv.StartTLS()
	defer srv.Close()
	_, port, _ := net.SplitHostPort(srv.Listener.Addr().String())
	if err := ProbeConsole(context.Background(), data, ServerInfo{MgmtListen: "127.0.0.1:" + port, ProbeKey: "k1"}); err != nil {
		t.Fatalf("expired console certificate: %v", err)
	}
	if gotKey.Load() != "k1" {
		t.Fatalf("probe key not sent: %v", gotKey.Load())
	}
}
