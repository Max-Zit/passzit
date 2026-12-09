package helper

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"path/filepath"
	"time"
)

// ProbeName is the TLS server name of the health checks: the console
// answers it with its own self-signed certificate (tls/console.crt) even
// when a trusted certificate is active, so the check can pin that one.
const ProbeName = "localhost"

// ReadServerInfo reads ServerFile (written by the console at start).
func ReadServerInfo(dataDir string) (ServerInfo, error) {
	var info ServerInfo
	b, err := readFile(filepath.Join(dataDir, "helper", ServerFile), 64<<10)
	if err != nil {
		return info, err
	}
	return info, json.Unmarshal(b, &info)
}

// probeHost is the address that reaches a console listening on host: the
// loopback address when it listens on all addresses, else that address
// (a console bound to one address does not answer on 127.0.0.1).
func probeHost(host string) string {
	if host == "" {
		return "127.0.0.1"
	}
	if a, err := netip.ParseAddr(host); err == nil && a.IsUnspecified() {
		if a.Is4() {
			return "127.0.0.1"
		}
		return "::1"
	}
	return host
}

// ProbeConsole checks that the console of dataDir answers its sign-in page
// (the update helper after an install, the container's health check). It
// trusts only the console's own certificate.
func ProbeConsole(ctx context.Context, dataDir string, info ServerInfo) error {
	host, port, err := net.SplitHostPort(info.MgmtListen)
	if err != nil {
		return err
	}
	crt, err := readFile(filepath.Join(dataDir, "tls", "console.crt"), 1<<20)
	if err != nil {
		return fmt.Errorf("the console certificate: %w", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(crt) {
		return errors.New("the console certificate is unreadable")
	}
	hc := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{
		TLSClientConfig: &tls.Config{RootCAs: pool, ServerName: ProbeName, MinVersion: tls.VersionTLS12}}}
	defer hc.CloseIdleConnections()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+net.JoinHostPort(probeHost(host), port)+"/login", nil)
	if err != nil {
		return err
	}
	resp, err := hc.Do(req)
	if err != nil {
		return err
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20))
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("the console answered HTTP %d", resp.StatusCode)
	}
	return nil
}
