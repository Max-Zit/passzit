package web

// The admin API (/api/v1/) for central consoles such as FullZit. It is
// separate from the vault API (/api/…): it takes only admin API tokens
// (pza_…), never a session cookie or a device token, and those tokens are
// refused everywhere else. It reads counts and states only: it has no
// route to vault data and the server holds no key that could open it.

import (
	"context"
	"errors"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/max-zit/passzit/internal/netacl"
	"github.com/max-zit/passzit/internal/store"
	"github.com/max-zit/passzit/internal/update"
)

// adminAPIVersion is the version of the /api/v1/ contract.
const adminAPIVersion = 1

// adminAPIPrefix is the route group of the admin API.
const adminAPIPrefix = "/api/v1/"

// Limits of the admin API: requests of one token per minute, and failed
// tokens per minute from a trusted API client (those are not counted
// toward the address block).
const (
	adminAPIPerToken     = 60
	adminAPITrustedFails = 20
)

// isAdminAPIPath tells whether a request belongs to the admin API.
func isAdminAPIPath(p string) bool {
	return p == strings.TrimSuffix(adminAPIPrefix, "/") || strings.HasPrefix(p, adminAPIPrefix)
}

// v1Error is the error format of the admin API, the same in all Zit
// products: {"error":{"code","message","field"}}.
type v1Error struct {
	Error v1ErrorBody `json:"error"`
}

type v1ErrorBody struct {
	Code    string `json:"code"`
	Message string `json:"message"`
	Field   string `json:"field,omitempty"`
}

func writeV1Error(w http.ResponseWriter, status int, code, msg, field string) {
	writeJSON(w, status, v1Error{Error: v1ErrorBody{Code: code, Message: msg, Field: field}})
}

type adminTokenKey struct{}

func adminTokenFrom(r *http.Request) *store.AdminToken {
	t, _ := r.Context().Value(adminTokenKey{}).(*store.AdminToken)
	return t
}

// adminAPIRoute is an endpoint and the scope a token needs for it.
type adminAPIRoute struct {
	scope string
	h     func(*Server) http.HandlerFunc
}

// adminAPIRoutes are the endpoints; every one only reads. Each names its
// scope, so a later scope never opens an endpoint to every older token.
var adminAPIRoutes = map[string]adminAPIRoute{
	"/api/v1/zit/info":    {"read", func(s *Server) http.HandlerFunc { return s.v1Info }},
	"/api/v1/zit/summary": {"read", func(s *Server) http.HandlerFunc { return s.v1Summary }},
}

// adminAPI serves /api/v1/: the token is checked before anything else,
// so an unknown endpoint answers 401 too until a valid token comes.
func (s *Server) adminAPI() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		read := r.Method == http.MethodGet || r.Method == http.MethodHead
		// The two calls of a console that has no token yet (CONNECT v1).
		switch r.URL.Path {
		case connectAPI:
			if read {
				writeJSON(w, http.StatusOK, map[string]int{"version": 1})
				return
			}
			if r.Method != http.MethodDelete {
				w.Header().Set("Allow", "GET, HEAD, DELETE")
				writeV1Error(w, http.StatusMethodNotAllowed, "method_not_allowed", "Only GET and DELETE are supported.", "")
				return
			}
		case connectTokenAPI:
			if r.Method != http.MethodPost {
				w.Header().Set("Allow", "POST")
				writeV1Error(w, http.StatusMethodNotAllowed, "method_not_allowed", "Only POST is supported.", "")
				return
			}
			s.v1ConnectToken(w, r)
			return
		}
		tok, svc, ok := s.adminAPIAuth(w, r)
		if !ok {
			return
		}
		r = r.WithContext(context.WithValue(r.Context(), adminTokenKey{}, tok))
		h, known := adminAPIRoutes[r.URL.Path]
		// Each kind of token has its own endpoints; both may ask what this
		// server is.
		service := strings.HasPrefix(r.URL.Path, servicePrefix)
		if (svc != nil) != service && !(svc != nil && r.URL.Path == "/api/v1/zit/info") && (service || known || r.URL.Path == connectAPI) {
			writeV1Error(w, http.StatusForbidden, "insufficient_scope", "The token does not allow this endpoint.", "")
			return
		}
		switch {
		case r.URL.Path == connectAPI:
			s.v1ConnectEnd(w, r, tok)
		case service && read:
			s.serviceAPI(w, r, svc)
		case service:
			w.Header().Set("Allow", "GET, HEAD")
			writeV1Error(w, http.StatusMethodNotAllowed, "method_not_allowed", "Only GET is supported.", "")
		case svc != nil && known && read:
			s.v1InfoFor(w, r, tok, svc)
		case !known:
			writeV1Error(w, http.StatusNotFound, "not_found", "No such endpoint.", "")
		case r.Method != http.MethodGet && r.Method != http.MethodHead:
			w.Header().Set("Allow", "GET, HEAD")
			writeV1Error(w, http.StatusMethodNotAllowed, "method_not_allowed", "Only GET is supported.", "")
		case !slices.Contains(tok.Scopes, h.scope):
			writeV1Error(w, http.StatusForbidden, "insufficient_scope", "The token does not allow this endpoint.", "")
		default:
			h.h(s)(w, r)
		}
	})
}

// adminAPIAuth checks the bearer token. Wrong tokens count toward the
// address block like failed sign-ins, except from trusted API clients
// (Settings → Sign-in and security): those get 401 and a rate limit.
//
// The token of a service user comes back as svc, with the read token of
// its connection: that one decides whether it is valid and from where.
func (s *Server) adminAPIAuth(w http.ResponseWriter, r *http.Request) (_ *store.AdminToken, svc *store.ServiceUser, _ bool) {
	ctx := r.Context()
	ip := clientIP(r)
	trusted := s.trustedAPIClient(ctx, ip)
	now := s.now()
	if !trusted {
		if until := s.guard.blocked(ctx, ip); !until.IsZero() {
			w.Header().Set("Retry-After", strconv.Itoa(max(1, int(until.Sub(now).Seconds()))))
			writeV1Error(w, http.StatusTooManyRequests, "blocked", "Too many failed attempts from this address.", "")
			return nil, nil, false
		}
	}
	h := r.Header.Get("Authorization")
	scheme, raw, _ := strings.Cut(h, " ")
	raw = strings.TrimSpace(raw)
	if h == "" || !strings.EqualFold(scheme, "Bearer") || raw == "" {
		w.Header().Set("WWW-Authenticate", `Bearer realm="PassZit admin API"`)
		writeV1Error(w, http.StatusUnauthorized, "unauthorized", "An admin API token is required.", "")
		return nil, nil, false
	}
	fail := func(errCode, code, msg string, counted func()) (*store.AdminToken, *store.ServiceUser, bool) {
		if trusted {
			// never a block; past the limit 429 until the minute ends (a
			// valid token from the same address is not held up)
			if ok, wait := s.apiLimits.take("fail:"+ip, now, adminAPITrustedFails); !ok {
				w.Header().Set("Retry-After", strconv.Itoa(wait))
				writeV1Error(w, http.StatusTooManyRequests, "rate_limited", "Too many failed requests from this address.", "")
				return nil, nil, false
			}
		} else {
			s.guard.fail(ctx, ip, "", "admin API token")
		}
		if counted != nil {
			counted()
		}
		w.Header().Set("WWW-Authenticate", `Bearer realm="PassZit admin API", error="`+errCode+`"`)
		writeV1Error(w, http.StatusUnauthorized, code, msg, "")
		return nil, nil, false
	}
	var t *store.AdminToken
	var err error
	if strings.HasPrefix(raw, store.ServiceTokenPrefix) {
		if svc, err = s.store.ServiceByToken(ctx, raw); err == nil {
			t = &svc.Token
		}
	} else {
		t, err = s.store.AdminTokenByToken(ctx, raw)
	}
	if errors.Is(err, store.ErrNotFound) {
		return fail("invalid_token", "invalid_token", "The token is not valid.", nil)
	}
	if err != nil {
		s.log.Error("admin API token check failed", "err", err)
		writeV1Error(w, http.StatusInternalServerError, "internal", "Internal error.", "")
		return nil, nil, false
	}
	switch {
	case t.RevokedAt != nil || !t.OwnerActive:
		return fail("invalid_token", "invalid_token", "The token is not valid.", nil)
	case t.Expired(now):
		return fail("expired_token", "expired_token", "The token has expired.", nil)
	case !tokenAllows(t, ip):
		// the same answer as an unknown token: a leaked token must not be
		// confirmed from somewhere else (the audit log keeps the reason)
		return fail("invalid_token", "invalid_token", "The token is not valid.", func() {
			_ = s.store.Audit(ctx, "-", ip, "admin_token.denied", "admin_token:"+t.Prefix, "admin API token "+t.Name+" used from an address it does not allow")
		})
	}
	key, limit := "tok:"+strconv.FormatInt(t.ID, 10), adminAPIPerToken
	if svc != nil {
		key, limit = "svc:"+strconv.FormatInt(svc.ID, 10), servicePerToken
	}
	if ok, wait := s.apiLimits.take(key, now, limit); !ok {
		w.Header().Set("Retry-After", strconv.Itoa(wait))
		writeV1Error(w, http.StatusTooManyRequests, "rate_limited", "Too many requests with this token; wait a moment.", "")
		return nil, nil, false
	}
	if svc != nil {
		err = s.store.TouchService(ctx, svc, ip)
	} else {
		err = s.store.TouchAdminToken(ctx, t, ip)
	}
	if err != nil {
		s.log.Warn("recording the admin API token use failed", "err", err)
	}
	return t, svc, true
}

// trustedAPIClient tells whether the address is a trusted API client.
// A request through a trusted proxy counts by its forwarded address.
func (s *Server) trustedAPIClient(ctx context.Context, ip string) bool {
	a, ok := netacl.AddrOf(ip)
	if !ok {
		return false
	}
	return slices.Contains(s.security(ctx).TrustedAPIClients, a.Unmap().String())
}

// tokenAllows checks the token's own address list (addresses or networks).
func tokenAllows(t *store.AdminToken, ip string) bool {
	a, ok := netacl.AddrOf(ip)
	if !ok {
		return false
	}
	a = a.Unmap()
	for _, v := range t.AllowedIPs {
		if p, err := netip.ParsePrefix(v); err == nil && p.Contains(a) {
			return true
		}
		if b, err := netip.ParseAddr(v); err == nil && b.Unmap() == a {
			return true
		}
	}
	return false
}

// ---- endpoints

type v1TokenInfo struct {
	// Kind is "service" for the token of a service user, else absent.
	Kind      string    `json:"kind,omitempty"`
	Name      string    `json:"name"`
	Scopes    []string  `json:"scopes"`
	ExpiresAt time.Time `json:"expires_at"`
}

type v1InfoResp struct {
	Product    string      `json:"product"`
	Version    string      `json:"version"`
	APIVersion int         `json:"api_version"`
	Features   []string    `json:"features"`
	InstanceID string      `json:"instance_id"`
	Token      v1TokenInfo `json:"token"`
}

// adminAPIFeatures lists what this server's admin API offers.
var adminAPIFeatures = []string{"zit.info", "zit.summary", "error.v1", "trusted_api_clients", "connect.v1", "service.vaults"}

func (s *Server) v1Info(w http.ResponseWriter, r *http.Request) {
	s.v1InfoFor(w, r, adminTokenFrom(r), nil)
}

func (s *Server) v1InfoFor(w http.ResponseWriter, r *http.Request, t *store.AdminToken, svc *store.ServiceUser) {
	ti := v1TokenInfo{Name: t.Name, Scopes: t.Scopes, ExpiresAt: t.ExpiresAt.UTC()}
	if svc != nil {
		ti.Kind, ti.Name, ti.Scopes = "service", svc.Name, []string{"service:read"}
	}
	id, err := s.store.InstanceID(r.Context())
	if err != nil {
		s.log.Error("instance id", "err", err)
		writeV1Error(w, http.StatusInternalServerError, "internal", "Internal error.", "")
		return
	}
	writeJSON(w, http.StatusOK, v1InfoResp{Product: "passzit", Version: s.Version, APIVersion: adminAPIVersion, Features: adminAPIFeatures,
		InstanceID: id, Token: ti})
}

type v1Update struct {
	Available bool       `json:"available"`
	Current   string     `json:"current"`
	Latest    string     `json:"latest,omitempty"`
	Channel   string     `json:"channel"`
	CheckedAt *time.Time `json:"checked_at"`
}

type v1Backup struct {
	Enabled   bool       `json:"enabled"`
	Status    string     `json:"status"` // ok, failed, never, running
	LastRunAt *time.Time `json:"last_run_at"`
	LastOKAt  *time.Time `json:"last_ok_at"`
	// LastError is a code, not the text (that may name hosts and paths):
	// write_failed or copy_failed; the console page shows the details.
	LastError string `json:"last_error,omitempty"`
}

type v1TLS struct {
	ExpiresAt  *time.Time `json:"expires_at"`
	SelfSigned bool       `json:"self_signed"`
}

type v1SummaryResp struct {
	OK     bool              `json:"ok"`
	Users  store.UserSummary `json:"users"`
	Update v1Update          `json:"update"`
	Backup v1Backup          `json:"backup"`
	TLS    v1TLS             `json:"tls"`
}

func timePtr(t time.Time) *time.Time {
	if t.IsZero() {
		return nil
	}
	u := t.UTC()
	return &u
}

func (s *Server) v1Summary(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	users, err := s.store.Summary(ctx)
	if err != nil {
		s.log.Error("admin API summary", "err", err)
		writeV1Error(w, http.StatusInternalServerError, "internal", "Internal error.", "")
		return
	}
	var us UpdateSettings
	_ = s.store.GetSetting(ctx, settingUpdates, &us)
	up := v1Update{Current: s.Version, Channel: channelOf(us)}
	if m := s.latestRelease(ctx); m != nil {
		up.Latest = m.Version
		up.Available = update.Newer(m.Version, s.Version)
	}
	s.upd.mu.Lock()
	up.CheckedAt = timePtr(s.upd.checked)
	s.upd.mu.Unlock()

	b, err := s.backupSettings(ctx)
	if err != nil {
		s.log.Error("admin API summary", "err", err)
		writeV1Error(w, http.StatusInternalServerError, "internal", "Internal error.", "")
		return
	}
	bk := v1Backup{Enabled: b.Enabled, LastRunAt: timePtr(b.LastRun), LastOKAt: timePtr(b.LastOKAt)}
	switch {
	case s.backupRunning():
		bk.Status = "running"
	case b.LastRun.IsZero():
		bk.Status = "never"
	case b.LastOK:
		bk.Status = "ok"
	default:
		bk.Status = "failed"
	}
	lastFailed := !b.LastRun.IsZero() && !b.LastOK
	if lastFailed {
		bk.LastError = "write_failed"
		if b.LastError == "" && b.LastCopy != "" {
			bk.LastError = "copy_failed"
		}
	}
	if bk.LastOKAt == nil && b.LastOK { // backups made before 0.9.12
		bk.LastOKAt = bk.LastRunAt
	}
	var tl v1TLS
	if s.Certs != nil {
		trusted, self, _ := s.Certs.status()
		if trusted != nil {
			tl = v1TLS{ExpiresAt: timePtr(trusted.NotAfter), SelfSigned: trusted.SelfSigned}
		} else if self != nil {
			tl = v1TLS{ExpiresAt: timePtr(self.NotAfter), SelfSigned: true}
		}
	}
	writeJSON(w, http.StatusOK, v1SummaryResp{OK: !lastFailed, Users: users, Update: up, Backup: bk, TLS: tl})
}

// ---- rate limits

// windowLimits counts per key in one-minute windows.
type windowLimits struct {
	mu sync.Mutex
	m  map[string]rateWindow
}

func (l *windowLimits) window(key string, now time.Time) rateWindow {
	if l.m == nil {
		l.m = map[string]rateWindow{}
	}
	w := l.m[key]
	if now.Sub(w.start) >= time.Minute || now.Before(w.start) {
		if len(l.m) > 10000 {
			for k, x := range l.m {
				if now.Sub(x.start) >= time.Minute {
					delete(l.m, k)
				}
			}
		}
		w = rateWindow{start: now}
	}
	return w
}

func (l *windowLimits) wait(w rateWindow, now time.Time) int {
	return max(1, int(w.start.Add(time.Minute).Sub(now).Seconds()+0.999))
}

// give takes back one counted request of this window.
func (l *windowLimits) give(key string, now time.Time) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if w := l.window(key, now); w.n > 0 {
		w.n--
		l.m[key] = w
	}
}

// take counts one request; false (and the seconds to wait) over the limit.
func (l *windowLimits) take(key string, now time.Time, limit int) (bool, int) {
	l.mu.Lock()
	defer l.mu.Unlock()
	w := l.window(key, now)
	if w.n >= limit {
		l.m[key] = w
		return false, l.wait(w, now)
	}
	w.n++
	l.m[key] = w
	return true, 0
}
