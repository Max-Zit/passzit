package web

import (
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"
)

// An address the server does not have does not keep the console down.
func TestListenConsole(t *testing.T) {
	wait := listenWait
	listenWait = time.Millisecond
	defer func() { listenWait = wait }()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	free, err := net.Listen("tcp", ":0")
	if err != nil {
		t.Fatal(err)
	}
	port := strconv.Itoa(free.Addr().(*net.TCPAddr).Port)
	_ = free.Close()

	const elsewhere = "192.0.2.1:" // an address of no server
	l, used, err := ListenConsole(t.Context(), elsewhere+port, false, log)
	if err != nil || used != ":"+port {
		t.Fatalf("%q %v", used, err)
	}
	_ = l.Close()
	if _, _, err := ListenConsole(t.Context(), elsewhere+port, true, log); err == nil {
		t.Fatal("an address from the command line was widened")
	}
	busy, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer busy.Close()
	if l, used, err := ListenConsole(t.Context(), busy.Addr().String(), false, log); err == nil {
		_ = l.Close()
		t.Fatalf("a console only for this computer was opened on %s", used)
	}

	if !canListen(t.Context(), "127.0.0.1:"+port, ":8443") || canListen(t.Context(), elsewhere+port, ":8443") || canListen(t.Context(), busy.Addr().String(), ":8443") {
		t.Fatal("canListen")
	}
	// its own port is not free, the address decides
	if !canListen(t.Context(), busy.Addr().String(), busy.Addr().String()) || canListen(t.Context(), elsewhere+port, ":"+port) {
		t.Fatal("canListen on the own port")
	}
}

func TestListenAddressSaved(t *testing.T) {
	e := newEnv(t)
	admin := e.setupAdmin()
	e.srv.RunningMgmt = ":8443"
	vals := func(addr string) url.Values {
		return url.Values{"mgmt_listen": {addr}, "mgmt_allowed": {"127.0.0.1\n10.0.0.0/8"}}
	}
	if code, page := admin.form("/settings/network", vals("192.0.2.1:8443")); code != http.StatusBadRequest || !strings.Contains(page, "cannot listen on this address") {
		t.Fatalf("an address of another server: %d", code)
	}
	if n, _ := e.srv.Network(t.Context()); n.MgmtListen != ":8443" {
		t.Fatalf("saved %s", n.MgmtListen)
	}
	if code, _ := admin.form("/settings/network", vals("127.0.0.1:8443")); code != http.StatusSeeOther {
		t.Fatalf("an address it has: %d", code)
	}
	if err := ResetMgmtAllowList(t.Context(), e.st); err != nil {
		t.Fatal(err)
	}
	if n, _ := e.srv.Network(t.Context()); n.MgmtListen != ":8443" || len(n.TrustedProxies) != 0 {
		t.Fatalf("after the reset %+v", n)
	}
	// the server started on another address than the saved one
	if err := e.srv.SaveNetwork(t.Context(), NetworkSettings{MgmtListen: "192.0.2.1:8443", MgmtAllowed: []string{"127.0.0.1"}}); err != nil {
		t.Fatal(err)
	}
	e.srv.ListenFailed = "192.0.2.1:8443"
	if _, page := admin.get("/settings/network"); !strings.Contains(page, "could not listen on 192.0.2.1:8443, so it listens on :8443") {
		t.Fatal("the page does not say it")
	}
	// other settings can be saved meanwhile
	if code, _ := admin.form("/settings/network", vals("192.0.2.1:8443")); code != http.StatusSeeOther {
		t.Fatalf("the address as it is: %d", code)
	}
}
