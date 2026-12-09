package web

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"

	"github.com/max-zit/passzit/internal/helper"
	"github.com/max-zit/passzit/internal/netacl"
)

// The health probe passes the allow-list with the probe key: loopback set
// as a trusted proxy, and a console bound to an address its own list does
// not allow. Without the key, or for anything but GET /login, it does not.
func TestProbeRequestPassesACL(t *testing.T) {
	s := &Server{ProbeKey: "probe-secret"}
	s.MgmtACL = netacl.NewManagement([]netip.Prefix{netip.MustParsePrefix("192.168.50.0/24")})
	s.MgmtACL.SetProxies([]netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")})
	h := s.realClient(s.aclCheck(s.MgmtACL, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {})))
	do := func(method, path, peer, local, key string) int {
		r := httptest.NewRequest(method, path, nil)
		r.RemoteAddr = peer
		if local != "" {
			la, _ := net.ResolveTCPAddr("tcp", local)
			r = r.WithContext(context.WithValue(r.Context(), http.LocalAddrContextKey, la))
		}
		if key != "" {
			r.Header.Set(helper.ProbeHeader, key)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w.Code
	}
	cases := []struct {
		name                           string
		method, path, peer, local, key string
		want                           int
	}{
		{"loopback proxy, no key", "GET", "/login", "127.0.0.1:5000", "127.0.0.1:8443", "", http.StatusForbidden},
		{"loopback proxy, probe", "GET", "/login", "127.0.0.1:5000", "127.0.0.1:8443", "probe-secret", http.StatusOK},
		{"wrong key", "GET", "/login", "127.0.0.1:5000", "127.0.0.1:8443", "probe-secreT", http.StatusForbidden},
		{"other path", "GET", "/api/sync", "127.0.0.1:5000", "127.0.0.1:8443", "probe-secret", http.StatusForbidden},
		{"POST", "POST", "/login", "127.0.0.1:5000", "127.0.0.1:8443", "probe-secret", http.StatusForbidden},
		{"own address outside the list, no key", "GET", "/login", "10.9.9.9:5000", "10.9.9.9:8443", "", http.StatusForbidden},
		{"own address outside the list, probe", "GET", "/login", "10.9.9.9:5000", "10.9.9.9:8443", "probe-secret", http.StatusOK},
		{"another host with the key", "GET", "/login", "10.9.9.8:5000", "10.9.9.9:8443", "probe-secret", http.StatusForbidden},
		{"allowed client", "GET", "/login", "192.168.50.7:5000", "10.9.9.9:8443", "", http.StatusOK},
	}
	for _, c := range cases {
		if got := do(c.method, c.path, c.peer, c.local, c.key); got != c.want {
			t.Errorf("%s: %d, want %d", c.name, got, c.want)
		}
	}
	// a console without a probe key (not started by main) has no exception
	s.ProbeKey = ""
	if got := do("GET", "/login", "127.0.0.1:5000", "127.0.0.1:8443", ""); got != http.StatusForbidden {
		t.Errorf("empty probe key: %d", got)
	}
}
