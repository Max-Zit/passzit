package web

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/max-zit/passzit/internal/netacl"
	"github.com/max-zit/passzit/internal/store"
)

// Tests shorten these waits.
var (
	// listenWait: a DHCP address may come a moment after the network is "online".
	listenWait = 2 * time.Second
	// listenRetry is how often the saved address is tried again.
	listenRetry = 30 * time.Second
)

// localAddrs are the addresses of this server (tests replace it).
var localAddrs = func() []netip.Addr {
	ifs, err := net.InterfaceAddrs()
	if err != nil {
		return nil
	}
	var out []netip.Addr
	for _, a := range ifs {
		if n, ok := a.(*net.IPNet); ok {
			if ip, ok := netip.AddrFromSlice(n.IP); ok && !ip.IsLinkLocalUnicast() {
				out = append(out, ip.Unmap())
			}
		}
	}
	return out
}

var cgnat = netip.MustParsePrefix("100.64.0.0/10") // also Tailscale and other VPNs

// ConsoleListener is the console's port. When the saved address cannot be
// used (a typing mistake, another server after a restore, a port another
// program has taken), the console must not stay down, because the address can
// only be corrected there. Then it listens on this computer itself and on
// the private addresses of the server, never on a public one, and goes back
// to the saved address as soon as that one can be used.
type ConsoleListener struct {
	saved     string
	container bool
	log       *slog.Logger
	conns     chan net.Conn
	done      chan struct{}
	once      sync.Once

	mu   sync.Mutex
	open []net.Listener // more than one, or not the saved address: the fallback
	back bool           // on the saved address
}

// ListenConsole opens the console's port. An address from the command line
// (fixed) and one of this computer itself (a console only for a
// proxy on the same server) are never replaced by others; a container has
// its network from outside, so it falls back to all addresses.
func ListenConsole(ctx context.Context, addr string, fixed, container bool, log *slog.Logger) (*ConsoleListener, error) {
	host, port, err := splitListen(addr)
	if err != nil {
		return nil, err
	}
	cl := &ConsoleListener{saved: addr, container: container, log: log, conns: make(chan net.Conn), done: make(chan struct{})}
	for i := 0; ; i++ {
		var l net.Listener
		if l, err = listenTCP(ctx, addr); err == nil {
			cl.back = true
			cl.serve(l)
			return cl, nil
		}
		if i == 5 {
			break
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(listenWait):
		}
	}
	failed := fmt.Errorf("listener %s: %w", addr, err)
	ip, _ := netip.ParseAddr(host)
	if fixed || ip.IsLoopback() {
		return nil, failed
	}
	ports := []int{port}
	if _, std, _ := splitListen(defaultNetwork().MgmtListen); std != port {
		ports = append(ports, std)
	}
	var best []net.Listener
	for _, p := range ports {
		ls := cl.fallback(ctx, p, nil)
		if len(best) == 0 || reaches(ls) {
			closeAll(best)
			best = ls
		} else {
			closeAll(ls)
		}
		if reaches(best) {
			break // else only this computer itself reaches it: is the other port better?
		}
	}
	if len(best) == 0 {
		return nil, failed
	}
	cl.serve(best...)
	log.Error("the console cannot use its address and listens on others; correct it under Settings → Network and access", "addr", addr, "err", err, "using", strings.Join(cl.Addrs(), ", "))
	return cl, nil
}

func listenTCP(ctx context.Context, addr string) (net.Listener, error) {
	var lc net.ListenConfig
	return lc.Listen(ctx, "tcp", addr)
}

// fallback opens port on the private addresses of the server first, then on
// the loopback ones; have are the addresses it is on already.
func (c *ConsoleListener) fallback(ctx context.Context, port int, have map[string]bool) []net.Listener {
	p := strconv.Itoa(port)
	if c.container {
		if len(have) > 0 {
			return nil
		}
		if l, err := listenTCP(ctx, ":"+p); err == nil {
			return []net.Listener{l}
		}
		return nil
	}
	var ls []net.Listener
	addrs := localAddrs()
	slices.SortStableFunc(addrs, func(a, b netip.Addr) int {
		rank := func(x netip.Addr) int {
			if x.IsLoopback() {
				return 1
			}
			return 0
		}
		return rank(a) - rank(b)
	})
	for _, a := range addrs {
		if !a.IsLoopback() && !a.IsPrivate() && !cgnat.Contains(a) {
			continue
		}
		if at := net.JoinHostPort(a.String(), p); have[at] || at == c.saved { // (the saved one is taken by tryBack only)
			continue
		}
		if l, err := listenTCP(ctx, net.JoinHostPort(a.String(), p)); err == nil {
			ls = append(ls, l)
		}
	}
	return ls
}

// reaches: one of the listeners can be reached from another computer.
func reaches(ls []net.Listener) bool {
	for _, l := range ls {
		if a, ok := netacl.AddrOf(l.Addr().String()); ok && !a.IsLoopback() {
			return true
		}
	}
	return false
}

func closeAll(ls []net.Listener) {
	for _, l := range ls {
		_ = l.Close()
	}
}

// serve adds listeners and hands their connections to Accept.
func (c *ConsoleListener) serve(ls ...net.Listener) {
	c.mu.Lock()
	c.open = append(c.open, ls...)
	c.mu.Unlock()
	for _, l := range ls {
		go func() {
			for {
				conn, err := l.Accept()
				if errors.Is(err, net.ErrClosed) {
					return
				}
				if err != nil { // too many open files: later
					select {
					case <-c.done:
						return
					case <-time.After(100 * time.Millisecond):
					}
					continue
				}
				select {
				case c.conns <- conn:
				case <-c.done:
					_ = conn.Close()
					return
				}
			}
		}()
	}
}

// Accept implements net.Listener.
func (c *ConsoleListener) Accept() (net.Conn, error) {
	select {
	case conn := <-c.conns:
		return conn, nil
	case <-c.done:
		return nil, net.ErrClosed
	}
}

// Close implements net.Listener.
func (c *ConsoleListener) Close() error {
	c.once.Do(func() { close(c.done) })
	c.mu.Lock()
	defer c.mu.Unlock()
	closeAll(c.open)
	c.open = nil
	return nil
}

// Addr implements net.Listener.
func (c *ConsoleListener) Addr() net.Addr {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.open) == 0 {
		return &net.TCPAddr{}
	}
	return c.open[0].Addr()
}

// Addrs is where the console listens: the saved address, or the ones it
// uses instead (the best one first).
func (c *ConsoleListener) Addrs() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.back {
		return []string{c.saved}
	}
	var out []string
	for _, l := range c.open {
		out = append(out, l.Addr().String())
	}
	return out
}

// OK tells whether the console has its saved address.
func (c *ConsoleListener) OK() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.back
}

// Return tries the saved address again and again until it can be used, and
// closes the others then. Meanwhile it also takes private addresses the
// server got later (DHCP). tried is called after every try that did not
// work, changed when the console has its address.
func (c *ConsoleListener) Return(ctx context.Context, tried func(first bool), changed func()) {
	for first := true; ; first = false {
		select {
		case <-ctx.Done():
			return
		case <-c.done:
			return
		case <-time.After(listenRetry):
		}
		if c.tryBack(ctx) {
			c.log.Info("the console has its address again", "addr", c.saved)
			changed()
			return
		}
		c.addNew(ctx)
		tried(first)
	}
}

// addNew listens on the private addresses it is not on yet.
func (c *ConsoleListener) addNew(ctx context.Context) {
	have, port := map[string]bool{}, 0
	for _, a := range c.Addrs() {
		have[a] = true
		if _, p, err := splitListen(a); err == nil {
			port = p
		}
	}
	if port == 0 { // none left: the port of the settings
		_, port, _ = splitListen(c.saved)
	}
	c.serve(c.fallback(ctx, port, have)...)
}

func (c *ConsoleListener) tryBack(ctx context.Context) bool {
	l, err := listenTCP(ctx, c.saved)
	if err != nil {
		// ":8443" while the console itself has 8443 on some addresses: they
		// are in the way. Only when every other address is free too are they
		// given up for a moment.
		host, port, _ := splitListen(c.saved)
		if ip, _ := netip.ParseAddr(host); host != "" && !ip.IsUnspecified() {
			return false
		}
		c.mu.Lock()
		mine, same := map[string]bool{}, false
		for _, o := range c.open {
			mine[o.Addr().String()] = true
			_, p, _ := splitListen(o.Addr().String())
			same = same || p == port
		}
		c.mu.Unlock()
		if !same {
			return false
		}
		for _, a := range localAddrs() {
			at := net.JoinHostPort(a.String(), strconv.Itoa(port))
			if mine[at] {
				continue
			}
			t, err := listenTCP(ctx, at)
			if err != nil {
				return false
			}
			_ = t.Close()
		}
		c.mu.Lock()
		closeAll(c.open)
		c.open = nil
		c.mu.Unlock()
		if l, err = listenTCP(ctx, c.saved); err != nil {
			return false // addNew takes them again
		}
	}
	c.mu.Lock()
	old := c.open
	c.open = nil
	c.back = true
	c.mu.Unlock()
	c.serve(l)
	closeAll(old)
	select {
	case <-c.done: // closed meanwhile
		_ = l.Close()
	default:
	}
	return true
}

// ---- what the pages and the administrators hear of it

const settingListenMail = "listen_mail"

// listenState: the console is not on its saved address.
type listenState struct {
	failed string
	now    []string
}

// SetListening tells the server where it listens. failed is the saved
// address when it could not be used ("" when it is in use).
func (s *Server) SetListening(failed string, now []string) {
	if failed == "" {
		s.listening.Store(nil)
	} else {
		s.listening.Store(&listenState{failed: failed, now: now})
	}
	if s.Certs != nil && len(now) > 0 {
		if _, port, err := net.SplitHostPort(now[0]); err == nil {
			s.Certs.mu.Lock()
			s.Certs.port = port
			s.Certs.mu.Unlock()
		}
	}
}

// ListenAudit writes the change of the address into the audit log.
func ListenAudit(ctx context.Context, st *store.Store, saved string, now []string, ok bool) {
	msg := "the console cannot listen on " + saved + " and listens on " + strings.Join(now, ", ")
	if ok {
		msg = "the console listens on " + saved + " again"
	}
	_ = st.Audit(ctx, "-", "local", "server.listen", "settings", msg)
}

// MailListening tells the administrators once per address (not at every
// start) that the console listens elsewhere; ok forgets it.
func (s *Server) MailListening(ctx context.Context, saved string, now []string, ok bool) {
	var told string
	if err := s.store.GetSetting(ctx, settingListenMail, &told); err != nil {
		s.log.Error("listen address", "err", err)
		return
	}
	want := saved
	if ok {
		want = ""
	}
	if told == want {
		return
	}
	if err := s.store.SetSetting(ctx, settingListenMail, want); err != nil {
		s.log.Error("listen address", "err", err)
		return
	}
	if ok {
		return
	}
	s.notifyAdmins(ctx, mailText{Subject: "The console cannot use its address",
		Lines: [][]any{{"The PassZit console could not listen on %s, so it listens on %s until that address can be used.", saved, strings.Join(now, ", ")},
			{"Correct the listen address under Settings → Network and access if it is not right any more."}}}, "/settings/network")
}

// canListen tells whether the console could listen on addr after a restart;
// running are the addresses it has now.
func canListen(ctx context.Context, addr string, running []string) bool {
	host, port, err := splitListen(addr)
	if err != nil {
		return false
	}
	// The port it has itself is not free: then only the address is tried.
	for _, r := range running {
		if _, now, err := splitListen(r); err == nil && now == port {
			port = 0
			break
		}
	}
	l, err := listenTCP(ctx, net.JoinHostPort(host, strconv.Itoa(port)))
	if err != nil {
		return false
	}
	_ = l.Close()
	return true
}

// runningAddrs is where the console listens now.
func (s *Server) runningAddrs() []string {
	if st := s.listening.Load(); st != nil {
		return st.now
	}
	return []string{s.RunningMgmt}
}
