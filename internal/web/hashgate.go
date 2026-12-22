package web

import (
	"net/http"
	"sync"
)

// The number of password checks one address may have waiting or running at
// the same time. The slots of internal/auth are shared by everybody: with
// this, one address cannot fill the queue in front of them, and parallel
// guesses cannot run far ahead of the counter of failed attempts.
const hashesPerAddress = 16

var hashGates = struct {
	mu sync.Mutex
	n  map[string]int
}{n: map[string]int{}}

// hashGate admits a request that makes the server compute a password hash;
// release must be called when ok. It answers 503 otherwise.
func (s *Server) hashGate(w http.ResponseWriter, r *http.Request) (release func(), ok bool) {
	k := guardKey(clientIP(r))
	hashGates.mu.Lock()
	defer hashGates.mu.Unlock()
	if hashGates.n[k] >= hashesPerAddress {
		s.busy(w, r)
		return nil, false
	}
	hashGates.n[k]++
	return func() {
		hashGates.mu.Lock()
		defer hashGates.mu.Unlock()
		if hashGates.n[k]--; hashGates.n[k] <= 0 {
			delete(hashGates.n, k)
		}
	}, true
}
