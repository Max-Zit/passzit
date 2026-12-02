package main

import (
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"github.com/max-zit/passzit/internal/helper"
)

// The server in the container image (the image sets PASSZIT_CONTAINER): it
// is updated by pulling a new image, not by the root helper; the console
// says so instead of offering Install.

func inContainer() bool { return os.Getenv("PASSZIT_CONTAINER") != "" }

// checkHealth is the container's HEALTHCHECK (the image has no shell or curl):
// the console of this data directory answers its sign-in page.
func checkHealth(dataDir string) error {
	var info helper.ServerInfo
	b, err := os.ReadFile(filepath.Join(dataDir, "helper", helper.ServerFile)) // #nosec G304 -- our own file
	if err != nil || json.Unmarshal(b, &info) != nil {
		return errors.New("the server has not started yet")
	}
	_, port, err := net.SplitHostPort(info.MgmtListen)
	if err != nil {
		return err
	}
	hc := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, InsecureSkipVerify: true}}} // #nosec G402 -- the local console, only checked for an answer
	resp, err := hc.Get("https://" + net.JoinHostPort("127.0.0.1", port) + "/login")
	if err != nil {
		return err
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("the console answered HTTP %d", resp.StatusCode)
	}
	return nil
}
