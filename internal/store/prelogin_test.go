package store

import (
	"testing"
	"time"

	"github.com/max-zit/passzit/internal/vaultcrypto"
)

// Unknown addresses answer like accounts: one answer per address, moving
// only forward to later policies, spread over time, some never.
func TestFakeKDFHistory(t *testing.T) {
	a := vaultcrypto.KDF{Alg: "argon2id", M: 65536, T: 3, P: 4}
	b := vaultcrypto.KDF{Alg: "argon2id", M: 131072, T: 3, P: 4}
	c := vaultcrypto.KDF{Alg: "argon2id", M: 262144, T: 4, P: 4}
	t0 := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	h := []kdfEpoch{{KDF: a}, {KDF: b, Since: t0}}
	order := map[vaultcrypto.KDF]int{a: 0, b: 1, c: 2}

	moved, stayed := 0, 0
	for i := range 4096 {
		pick := []byte{byte(i), byte(i * 37), byte(i * 91)}
		if got := fakeFromHistory(h, pick, t0.Add(-time.Hour)); got != a {
			t.Fatalf("before the change every address answers the old settings, got %+v", got)
		}
		// never backward, and the answer at one time is always the same
		last := 0
		for d := 0; d <= 70; d += 5 {
			now := t0.Add(time.Duration(d) * 24 * time.Hour)
			got := fakeFromHistory(h, pick, now)
			if got != fakeFromHistory(h, pick, now) {
				t.Fatal("not stable")
			}
			if order[got] < last {
				t.Fatalf("address %d moved back at day %d", i, d)
			}
			last = order[got]
		}
		if last == 1 {
			moved++
		} else {
			stayed++
		}
	}
	if stayed == 0 || moved < stayed*3 {
		t.Fatalf("after the spread most addresses move, some stay: moved %d, stayed %d", moved, stayed)
	}
	// halfway through the spread only part of the addresses moved
	half := 0
	for i := range 4096 {
		if fakeFromHistory(h, []byte{byte(i), byte(i * 37), byte(i * 91)}, t0.Add(30*24*time.Hour)) == b {
			half++
		}
	}
	if half == 0 || half >= moved {
		t.Fatalf("halfway: %d of %d moved", half, moved)
	}

	// a history that starts with the policy alone
	if got := fakeFromHistory([]kdfEpoch{{KDF: c}}, []byte{1, 2, 3}, t0); got != c {
		t.Fatalf("single setting: %+v", got)
	}
	// several settings before the history: the address picks one of them
	seen := map[vaultcrypto.KDF]bool{}
	for i := range 64 {
		seen[fakeFromHistory([]kdfEpoch{{KDF: a}, {KDF: b}, {KDF: c, Since: t0}}, []byte{byte(i), 0, 0}, t0)] = true
	}
	if !seen[a] || !seen[b] {
		t.Fatalf("start spread over the old settings: %v", seen)
	}
}

// A long history drops dated changes, never the starting settings.
func TestKDFHistoryCut(t *testing.T) {
	a := vaultcrypto.KDF{Alg: "argon2id", M: 65536, T: 3, P: 4}
	h := []kdfEpoch{{KDF: a}}
	t0 := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	for i := range 40 {
		h = append(h, kdfEpoch{KDF: vaultcrypto.KDF{Alg: "argon2id", M: 65536 + 1024*(i+1), T: 3, P: 4}, Since: t0.Add(time.Duration(i) * time.Hour)})
		h = cutKDFHistory(h)
	}
	if len(h) != maxKDFHistory+1 || h[0].KDF != a || !h[0].Since.IsZero() || h[len(h)-1].KDF.M != 65536+1024*40 {
		t.Fatalf("cut: %d entries, first %+v", len(h), h[0])
	}
}
