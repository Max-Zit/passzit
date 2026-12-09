package helper

import (
	"context"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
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

// consoleKeys reads the public keys of the certificates in console.crt.
func consoleKeys(pemBytes []byte) [][]byte {
	var keys [][]byte
	for {
		var blk *pem.Block
		blk, pemBytes = pem.Decode(pemBytes)
		if blk == nil {
			return keys
		}
		if blk.Type != "CERTIFICATE" {
			continue
		}
		if c, err := x509.ParseCertificate(blk.Bytes); err == nil {
			keys = append(keys, c.RawSubjectPublicKeyInfo)
		}
	}
}

// pinnedKey accepts a server whose leaf certificate carries one of keys.
// The validity dates are not checked: the self-signed console certificate
// is never renewed, and the handshake already proves that the server holds
// the private key, which is all the pin is about.
func pinnedKey(keys [][]byte) func(tls.ConnectionState) error {
	return func(cs tls.ConnectionState) error {
		if len(cs.PeerCertificates) == 0 {
			return errors.New("the console sent no certificate")
		}
		got := cs.PeerCertificates[0].RawSubjectPublicKeyInfo
		for _, k := range keys {
			if subtle.ConstantTimeCompare(got, k) == 1 {
				return nil
			}
		}
		return errors.New("the console answered with another certificate than its own")
	}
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
	keys := consoleKeys(crt)
	if len(keys) == 0 {
		return errors.New("the console certificate is unreadable")
	}
	hc := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{
		TLSClientConfig: &tls.Config{
			// #nosec G402 -- the chain check is replaced by the key pin of VerifyConnection
			InsecureSkipVerify: true, VerifyConnection: pinnedKey(keys),
			ServerName: ProbeName, MinVersion: tls.VersionTLS12}}}
	defer hc.CloseIdleConnections()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+net.JoinHostPort(probeHost(host), port)+"/login", nil)
	if err != nil {
		return err
	}
	if info.ProbeKey != "" {
		req.Header.Set(ProbeHeader, info.ProbeKey)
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
