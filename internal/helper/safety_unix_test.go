//go:build !windows

package helper

import (
	"context"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

// A FIFO as request.json must not block the helper.
func TestRequestFIFORefused(t *testing.T) {
	h, fs := newHelper(t)
	_ = os.MkdirAll(h.dir(), 0o750)
	if err := syscall.Mkfifo(filepath.Join(h.dir(), RequestFile), 0o600); err != nil {
		t.Skip("no FIFO here:", err)
	}
	done := make(chan error, 1)
	go func() { done <- h.Handle(context.Background()) }()
	select {
	case err := <-done:
		if err == nil || fs.ran("systemctl") {
			t.Fatalf("handled a FIFO: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the helper blocks on a FIFO")
	}
}
