package web

import (
	"context"
	"errors"
	"io"
	"net/http"
	"regexp"
	"strconv"
	"sync"
	"time"

	"github.com/max-zit/passzit/internal/store"
)

// ---- encrypted attachments: the browser seals each file with its own key
// (kept inside the encrypted item); the server stores bytes it cannot read.

func (s *Server) apiPutAttachment(w http.ResponseWriter, r *http.Request) {
	p := s.policy(r.Context())
	max := int64(p.MaxFileMB)<<20 + 64
	release, ok := s.upload(w, r, max)
	if !ok {
		return
	}
	defer release()
	slowLine(w, max)
	data, err := io.ReadAll(io.LimitReader(r.Body, max+1))
	if err != nil {
		apiError(w, http.StatusBadRequest, "bad_request", "The request could not be read.")
		return
	}
	err = s.store.PutAttachment(r.Context(), userFrom(r).ID, r.PathValue("item"), r.PathValue("id"), data, max, int64(p.StorageMB)<<20)
	switch {
	case errors.Is(err, store.ErrQuota):
		apiError(w, http.StatusRequestEntityTooLarge, "quota", s.msg(r, "Your storage for files is full (%d MB).", p.StorageMB))
		return
	case err != nil:
		s.vaultErr(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]int{"size": len(data)})
}

// slowLine gives a transfer of up to n bytes the time a slow line needs
// (about 100 KB/s) instead of the server's usual limits.
func slowLine(w http.ResponseWriter, n int64) {
	d := time.Minute + time.Duration(n/(100<<10))*time.Second
	rc := http.NewResponseController(w)
	_ = rc.SetReadDeadline(time.Now().Add(d))
	_ = rc.SetWriteDeadline(time.Now().Add(d + time.Minute))
}

func (s *Server) apiGetAttachment(w http.ResponseWriter, r *http.Request) {
	free, ok := s.bigAnswer(w, r, "file")
	if !ok {
		return
	}
	defer free()
	data, err := s.store.Attachment(r.Context(), userFrom(r).ID, r.PathValue("id"))
	if err != nil {
		s.vaultErr(w, r, err)
		return
	}
	sendSealed(w, data)
}

func sendSealed(w http.ResponseWriter, data []byte) {
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Length", strconv.Itoa(len(data)))
	slowLine(w, int64(len(data)))
	_, _ = w.Write(data)
}

func (s *Server) apiDeleteAttachment(w http.ResponseWriter, r *http.Request) {
	item, vault, shared, err := s.store.DeleteAttachment(r.Context(), userFrom(r).ID, r.PathValue("id"), r.URL.Query().Get("item"))
	if err != nil {
		s.vaultErr(w, r, err)
		return
	}
	if shared { // personal vaults are nobody else's business
		s.audit(r, "file.delete", "vault:"+vault, "file %s of item %s deleted", r.PathValue("id"), item)
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) apiStorage(w http.ResponseWriter, r *http.Request) {
	used, err := s.store.StorageUsed(r.Context(), userFrom(r).ID)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	p := s.policy(r.Context())
	writeJSON(w, http.StatusOK, map[string]int64{"used": used, "quota": int64(p.StorageMB) << 20, "max_file": int64(p.MaxFileMB) << 20})
}

// ---- breach check: k-anonymity range queries of the Have I Been Pwned
// password list. The browser sends only the first five hex characters of a
// password's SHA-1; the server asks the service with padding switched on,
// so neither the server nor the service learns the password.

var hashPrefixRE = regexp.MustCompile(`^[0-9A-F]{5}$`)

// BreachURL is the range API (tests point it to a local server).
var BreachURL = "https://api.pwnedpasswords.com/range/"

var breachClient = &http.Client{Timeout: 15 * time.Second}

func (s *Server) apiBreach(w http.ResponseWriter, r *http.Request) {
	if !s.policy(r.Context()).BreachCheck {
		apiError(w, http.StatusForbidden, "off", s.msg(r, "The breach check is switched off by your administrator."))
		return
	}
	prefix := r.PathValue("prefix")
	if !hashPrefixRE.MatchString(prefix) {
		apiError(w, http.StatusBadRequest, "bad_request", "Five upper-case hex characters expected.")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, BreachURL+prefix, nil)
	req.Header.Set("Add-Padding", "true")
	req.Header.Set("User-Agent", "PassZit/"+s.Version)
	resp, err := breachClient.Do(req) // #nosec G704 -- a fixed service address, the path is checked above
	if err != nil {
		s.log.Warn("breach check failed", "err", err)
		apiError(w, http.StatusBadGateway, "unreachable", s.msg(r, "The breach check service cannot be reached."))
		return
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		apiError(w, http.StatusBadGateway, "unreachable", s.msg(r, "The breach check service cannot be reached."))
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = io.Copy(w, io.LimitReader(resp.Body, 4<<20))
}

// answersPerUser is how many large answers (a sync, a file) one user may be
// getting at the same time: each is held in memory until the client has read
// it, and a client may read slowly or not at all.
const answersPerUser = 3

var (
	answersMu sync.Mutex
	answers   = map[string]chan struct{}{}
	// answerWait is how long a request waits for its turn (tests shorten it)
	answerWait = 20 * time.Second
)

// bigAnswer waits for one of the user's places; free must be called when ok,
// after the answer is written.
// Files and syncs have places of their own: pictures that load slowly do not
// hold up the vault.
func (s *Server) bigAnswer(w http.ResponseWriter, r *http.Request, kind string) (free func(), ok bool) {
	id := kind + strconv.FormatInt(userFrom(r).ID, 10)
	answersMu.Lock()
	c := answers[id]
	if c == nil {
		c = make(chan struct{}, answersPerUser)
		answers[id] = c
	}
	answersMu.Unlock()
	t := time.NewTimer(answerWait)
	defer t.Stop()
	select {
	case c <- struct{}{}:
		return func() { <-c }, true
	case <-r.Context().Done():
	case <-t.C:
	}
	w.Header().Set("Retry-After", "10")
	apiError(w, http.StatusServiceUnavailable, "busy", s.msg(r, "The server is busy with other large requests. Try again in a minute."))
	return nil, false
}
