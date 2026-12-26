package web

import "net/http"

// credChoices is the user's list of remembered credentials, sealed with the
// account key: which of their logins they use for items that hold none.
type credChoices struct {
	Data     string `json:"data"`
	Revision int64  `json:"revision"`
}

func (s *Server) apiCredChoices(w http.ResponseWriter, r *http.Request) {
	data, rev, err := s.store.CredChoices(r.Context(), userFrom(r).ID)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, credChoices{Data: data, Revision: rev})
}

func (s *Server) apiSetCredChoices(w http.ResponseWriter, r *http.Request) {
	var q credChoices
	if !readJSON(w, r, 300<<10, &q) {
		return
	}
	rev, err := s.store.SetCredChoices(r.Context(), userFrom(r).ID, q.Data, q.Revision)
	if err != nil {
		s.vaultErr(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, revResp{Revision: rev})
}
