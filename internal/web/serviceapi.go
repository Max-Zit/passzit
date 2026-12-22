package web

// The service API (/api/v1/service/): what the service user of a FullZit
// connection reads. Everything is still encrypted; only FullZit's own
// private key opens it. There is nothing here that writes.

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/max-zit/passzit/internal/store"
)

const (
	servicePrefix = "/api/v1/service/"
	// purposeHeader says why the service reads (percent-encoded UTF-8). A
	// header, not the query: it names customers and devices, and queries
	// end up in the logs of proxies.
	purposeHeader = "X-Zit-Purpose"
	maxPurpose    = 200
	// servicePerToken is the request limit per minute: an update of
	// hundreds of devices reads one login for each.
	servicePerToken = 600
)

// serviceLists bounds the item lists sent at once: each holds a database
// connection until its reader has taken it all.
var serviceLists = make(chan struct{}, 3)

// printable: no control or invisible formatting characters (a text of
// somebody else must not reorder or break the line it is shown in).
func printable(r rune) bool {
	return r != utf8.RuneError && !unicode.IsControl(r) && !unicode.Is(unicode.Cf, r) && r != '\u2028' && r != '\u2029'
}

func readPurpose(r *http.Request) (string, bool) {
	h := r.Header.Values(purposeHeader)
	if len(h) != 1 || len(h[0]) > maxPurpose*12 {
		return "", false
	}
	p, err := url.PathUnescape(h[0])
	if err != nil || !utf8.ValidString(p) {
		return "", false
	}
	p = strings.TrimSpace(p)
	if n := utf8.RuneCountInString(p); n == 0 || n > maxPurpose || strings.ContainsFunc(p, func(c rune) bool { return !printable(c) }) {
		return "", false
	}
	return p, true
}

// serviceAPI serves /api/v1/service/… for a service user.
func (s *Server) serviceAPI(w http.ResponseWriter, r *http.Request, v *store.ServiceUser) {
	notFound := func() { writeV1Error(w, http.StatusNotFound, "not_found", "Not found.", "") }
	fail := func(err error) {
		s.log.Error("service API", "err", err)
		writeV1Error(w, http.StatusInternalServerError, "internal", "Internal error.", "")
	}
	part := strings.Split(strings.TrimPrefix(r.URL.Path, servicePrefix), "/")
	if part[0] != "vaults" || len(part) == 2 || len(part) > 4 || len(part) > 2 && part[2] != "items" {
		notFound()
		return
	}
	ctx, ip := r.Context(), clientIP(r)
	if len(part) == 1 {
		list, err := s.store.ServiceVaults(ctx, v.ID)
		if err != nil {
			fail(err)
			return
		}
		if list == nil {
			list = []store.ServiceVault{}
		}
		writeJSON(w, http.StatusOK, map[string]any{"vaults": list})
		return
	}
	purpose, ok := readPurpose(r)
	if !ok {
		writeV1Error(w, http.StatusBadRequest, "purpose_required", "Say what the vault is read for in the header X-Zit-Purpose (percent-encoded, at most 200 characters).", purposeHeader)
		return
	}
	vault := part[1]
	if len(part) == 4 {
		it, err := s.store.ServiceItem(ctx, v, vault, part[3], ip, purpose)
		if errors.Is(err, store.ErrNotFound) {
			notFound()
			return
		}
		// a read that is not in the audit log is not answered
		if err == nil {
			err = s.store.Audit(ctx, v.Name, ip, "service.item.read", "item:"+it.ID, "vault "+vault+", purpose: "+purpose)
		}
		if err != nil {
			fail(err)
			return
		}
		writeJSON(w, http.StatusOK, it)
		return
	}
	select {
	case serviceLists <- struct{}{}:
		defer func() { <-serviceLists }()
	default:
		w.Header().Set("Retry-After", "5")
		writeV1Error(w, http.StatusTooManyRequests, "rate_limited", "Too many vaults are being listed; wait a moment.", "")
		return
	}
	err := s.store.ServiceListVault(ctx, v, vault, ip, purpose)
	if errors.Is(err, store.ErrNotFound) {
		notFound()
		return
	}
	if err == nil {
		err = s.store.Audit(ctx, v.Name, ip, "service.vault.list", "vault:"+vault, "vault listed, purpose: "+purpose)
	}
	if err != nil {
		fail(err)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = io.WriteString(w, `{"items":[`)
	enc, sep := json.NewEncoder(w), ""
	err = s.store.EachServiceItem(ctx, v.ID, vault, func(it store.ServiceItem) error {
		if _, err := io.WriteString(w, sep); err != nil {
			return err
		}
		sep = ","
		return enc.Encode(it)
	})
	if err != nil {
		// the answer has begun: break it off, so half a list is no list
		s.log.Warn("service API: the item list broke off", "err", err)
		panic(http.ErrAbortHandler)
	}
	_, _ = io.WriteString(w, "]}\n")
}

// ---- the managers' side: giving a vault to a service user

// apiServices lists the service users for the managers of shared vaults.
func (s *Server) apiServices(w http.ResponseWriter, r *http.Request) {
	ok, err := s.store.ManagesSharedVault(r.Context(), userFrom(r).ID)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	list := []store.VaultService{}
	if ok || userFrom(r).IsAdmin() {
		got, err := s.store.Services(r.Context())
		if err != nil {
			s.serverError(w, r, err)
			return
		}
		list = append(list, got...)
	}
	writeJSON(w, http.StatusOK, list)
}

func (s *Server) apiPutVaultService(w http.ResponseWriter, r *http.Request) {
	var q store.ServiceChange
	if !readJSON(w, r, 4<<10, &q) {
		return
	}
	u, id := userFrom(r), r.PathValue("id")
	name, added, err := s.store.PutVaultService(r.Context(), u.ID, u.Email, id, q)
	if err != nil {
		s.sharingErr(w, r, err)
		return
	}
	what := "end of the access changed"
	if added {
		what = "may read this vault"
	}
	s.audit(r, "vault.service", "vault:"+id, "service %d (%s): %s", q.ServiceID, name, what)
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) apiRemoveVaultService(w http.ResponseWriter, r *http.Request) {
	svc, ok := pathID(r, "service")
	if !ok {
		apiError(w, http.StatusNotFound, "not_found", s.msg(r, "Not found."))
		return
	}
	id := r.PathValue("id")
	name, err := s.store.RemoveVaultService(r.Context(), userFrom(r).ID, id, svc)
	if err != nil {
		s.sharingErr(w, r, err)
		return
	}
	s.audit(r, "vault.service.remove", "vault:"+id, "service %d (%s) may not read this vault any more", svc, name)
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}
