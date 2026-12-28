package web

import (
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"
)

// An address the server does not have does not keep the console down: it
// listens on private addresses only, and goes back when it can.
func TestListenConsole(t *testing.T) {
	wait, retry, local := listenWait, listenRetry, localAddrs
	listenWait, listenRetry = time.Millisecond, 20*time.Millisecond
	defer func() { listenWait, listenRetry, localAddrs = wait, retry, local }()
	log := slog.New(slog.DiscardHandler)
	ctx := t.Context()
	freePort := func() string {
		t.Helper()
		l, err := net.Listen("tcp", ":0")
		if err != nil {
			t.Fatal(err)
		}
		defer l.Close()
		return strconv.Itoa(l.Addr().(*net.TCPAddr).Port)
	}
	port := freePort()
	loop := netip.MustParseAddr("127.0.0.1")
	// what is not private is never used, whatever the interfaces say
	var asked []netip.Addr
	localAddrs = func() []netip.Addr { return asked }
	for _, a := range local() {
		if !a.IsLoopback() && !a.IsPrivate() && !cgnat.Contains(a) {
			asked = append(asked, a)
		}
	}
	asked = append(asked, netip.MustParseAddr("203.0.113.7"), loop)

	const elsewhere = "192.0.2.1:" // an address of no server
	cl, err := ListenConsole(ctx, elsewhere+port, false, false, log)
	if err != nil {
		t.Fatal(err)
	}
	if a := cl.Addrs(); cl.OK() || len(a) != 1 || a[0] != "127.0.0.1:"+port {
		t.Fatalf("listens on %v", a)
	}
	talk := func(cl *ConsoleListener, addr string) {
		t.Helper()
		go func() {
			if c, err := cl.Accept(); err == nil {
				_, _ = c.Write([]byte("ok"))
				_ = c.Close()
			}
		}()
		c, err := net.DialTimeout("tcp", addr, 5*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		if b, err := io.ReadAll(c); err != nil || string(b) != "ok" {
			t.Fatalf("%s answers %q %v", addr, b, err)
		}
	}
	talk(cl, "127.0.0.1:"+port)
	_ = cl.Close()
	if _, err := cl.Accept(); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("accept after close: %v", err)
	}

	if _, err := ListenConsole(ctx, elsewhere+port, true, false, log); err == nil {
		t.Fatal("an address from the command line was replaced")
	}
	busy, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	if cl, err := ListenConsole(ctx, busy.Addr().String(), false, false, log); err == nil {
		t.Fatalf("a console only for this computer was opened on %v", cl.Addrs())
	}
	wide, err := ListenConsole(ctx, elsewhere+port, false, true, log)
	if err != nil || wide.Addrs()[0] != "[::]:"+port && wide.Addrs()[0] != "0.0.0.0:"+port {
		t.Fatalf("container: %v", err)
	}
	_ = wide.Close()

	// the saved address comes back (here: it was only refused by the test)
	saved := busy.Addr().String()
	c2 := &ConsoleListener{saved: saved, log: log, conns: make(chan net.Conn), done: make(chan struct{})}
	other, err := net.Listen("tcp", "127.0.0.1:"+port)
	if err != nil {
		t.Fatal(err)
	}
	c2.serve(other)
	tried, changed := make(chan bool, 100), make(chan bool, 1)
	go c2.Return(ctx, func(first bool) { tried <- first }, func() { changed <- true })
	if !<-tried || <-tried {
		t.Fatal("first try")
	}
	talk(c2, "127.0.0.1:"+port)
	_ = busy.Close()
	select {
	case <-changed:
	case <-time.After(10 * time.Second):
		t.Fatal("does not go back")
	}
	if !c2.OK() || c2.Addrs()[0] != saved {
		t.Fatalf("after the return %v", c2.Addrs())
	}
	talk(c2, saved)
	if c, err := net.DialTimeout("tcp", "127.0.0.1:"+port, time.Second); err == nil {
		_ = c.Close()
		t.Fatal("the other address is still open")
	}
	_ = c2.Close()

	if free := freePort(); !canListen(ctx, "127.0.0.1:"+free, []string{":8443"}) || canListen(ctx, elsewhere+free, []string{":8443"}) {
		t.Fatal("canListen")
	}
	// its own port is not free, the address decides
	own, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer own.Close()
	at := own.Addr().String()
	if canListen(ctx, at, []string{":8443"}) || !canListen(ctx, at, []string{"10.1.1.1:8443", at}) || canListen(ctx, elsewhere+port, []string{":" + port}) {
		t.Fatal("canListen on the own port")
	}
}

// The administrators hear of it once, not at every start.
func TestListenMail(t *testing.T) {
	e, _, box := backupEnv(t)
	n := func() int { time.Sleep(100 * time.Millisecond); return box.count("The console cannot use its address") }
	for range 3 {
		e.srv.MailListening(t.Context(), "192.0.2.1:8443", []string{"10.0.0.5:8443"}, false)
	}
	if n() != 1 {
		t.Fatalf("%d mails", n())
	}
	e.srv.MailListening(t.Context(), "192.0.2.1:8443", nil, true)
	e.srv.MailListening(t.Context(), "192.0.2.1:8443", []string{"10.0.0.5:8443"}, false)
	if n() != 2 {
		t.Fatalf("after it worked again: %d mails", n())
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
	e.srv.SetListening("192.0.2.1:8443", []string{"10.0.0.5:8443", "127.0.0.1:8443"})
	if _, page := admin.get("/settings/network"); !strings.Contains(page, "could not listen on 192.0.2.1:8443, so it listens on 10.0.0.5:8443, 127.0.0.1:8443") {
		t.Fatal("the page does not say it")
	}
	// other settings can be saved meanwhile
	if code, _ := admin.form("/settings/network", vals("192.0.2.1:8443")); code != http.StatusSeeOther {
		t.Fatalf("the address as it is: %d", code)
	}
}

func (m *mailbox) count(subject string) (n int) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, s := range m.sent {
		if strings.Contains(s.subject, subject) {
			n++
		}
	}
	return n
}
