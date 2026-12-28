package web

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"strconv"
	"time"
)

// listenWait is how long the start waits for its address (a DHCP address may
// come a moment after the network is "online"); tests shorten it.
var listenWait = 2 * time.Second

// ListenConsole opens the console's port. An address that cannot be used (a
// typing mistake, another server after a restore, a port another program has
// taken) must not keep the console down, because it can only be corrected
// there: then it listens on the same port on all addresses, or on the
// standard port. The allow-list applies there too. used is the address it
// really has. An address from the command line (fixed) and one of this
// computer itself (a console only for a proxy on the same server) are never
// widened.
func ListenConsole(ctx context.Context, addr string, fixed bool, log *slog.Logger) (l net.Listener, used string, err error) {
	host, port, err := splitListen(addr)
	if err != nil {
		return nil, "", err
	}
	var lc net.ListenConfig
	for i := 0; ; i++ {
		if l, err = lc.Listen(ctx, "tcp", addr); err == nil {
			return l, addr, nil
		}
		if i == 5 {
			break
		}
		select {
		case <-ctx.Done():
			return nil, "", ctx.Err()
		case <-time.After(listenWait):
		}
	}
	ip, _ := netip.ParseAddr(host)
	if fixed || ip.IsLoopback() {
		return nil, "", fmt.Errorf("listener %s: %w", addr, err)
	}
	for _, other := range []string{":" + strconv.Itoa(port), defaultNetwork().MgmtListen} {
		if other == addr {
			continue
		}
		if l, oerr := lc.Listen(ctx, "tcp", other); oerr == nil {
			log.Error("the console cannot use its address and listens on another one; correct it under Settings → Network and access", "addr", addr, "err", err, "using", other)
			return l, other, nil
		}
	}
	return nil, "", fmt.Errorf("listener %s: %w", addr, err)
}

// canListen tells whether the console could listen on addr after a restart;
// running is the address it has now.
func canListen(ctx context.Context, addr, running string) bool {
	host, port, err := splitListen(addr)
	if err != nil {
		return false
	}
	// The port it has itself is not free: then only the address is tried.
	if _, now, err := splitListen(running); err == nil && now == port {
		port = 0
	}
	var lc net.ListenConfig
	l, err := lc.Listen(ctx, "tcp", net.JoinHostPort(host, strconv.Itoa(port)))
	if err != nil {
		return false
	}
	_ = l.Close()
	return true
}
