package store

import (
	"testing"
	"time"

	"github.com/max-zit/passzit/internal/vaultcrypto"
)

func fakeAt(h []kdfEpoch, pick []byte, now time.Time) vaultcrypto.KDF {
	k, _ := fakeFromHistory(h, pick, now)
	return k
}

func picks(i int) []byte { return []byte{byte(i), byte(i * 37), byte(i * 91)} }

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
		pick := picks(i)
		if got, since := fakeFromHistory(h, pick, t0.Add(-time.Hour)); got != a || !since.IsZero() {
			t.Fatalf("before the change every address answers the old settings, got %+v %v", got, since)
		}
		// never backward, and the answer at one time is always the same
		last := 0
		for d := 0; d <= 70; d += 5 {
			now := t0.Add(time.Duration(d) * 24 * time.Hour)
			got, since := fakeFromHistory(h, pick, now)
			if got != fakeAt(h, pick, now) {
				t.Fatal("not stable")
			}
			if order[got] < last {
				t.Fatalf("address %d moved back at day %d", i, d)
			}
			if (got == b) != since.Equal(t0) {
				t.Fatalf("since must name the change the answer came from: %+v %v", got, since)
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
		if fakeAt(h, picks(i), t0.Add(30*24*time.Hour)) == b {
			half++
		}
	}
	if half == 0 || half >= moved {
		t.Fatalf("halfway: %d of %d moved", half, moved)
	}

	// a history that starts with the policy alone
	if got := fakeAt([]kdfEpoch{{KDF: c}}, []byte{1, 2, 3}, t0); got != c {
		t.Fatalf("single setting: %+v", got)
	}
	// several settings before the history: the address picks one of them
	seen := map[vaultcrypto.KDF]bool{}
	for i := range 64 {
		seen[fakeAt([]kdfEpoch{{KDF: a}, {KDF: b}, {KDF: c, Since: t0}}, []byte{byte(i), 0, 0}, t0)] = true
	}
	if !seen[a] || !seen[b] {
		t.Fatalf("start spread over the old settings: %v", seen)
	}
}

// A weaker policy is never taken over: a client re-keys only to stronger
// settings (kdfWeaker), so an unknown address must not move either.
func TestFakeKDFWeakerPolicy(t *testing.T) {
	strong := vaultcrypto.KDF{Alg: "argon2id", M: 262144, T: 4, P: 4}
	weak := vaultcrypto.KDF{Alg: "argon2id", M: 65536, T: 3, P: 4}
	pb := vaultcrypto.KDF{Alg: "pbkdf2-sha256", T: 600000}
	pb2 := vaultcrypto.KDF{Alg: "pbkdf2-sha256", T: 900000}
	t0 := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	later := t0.Add(90 * 24 * time.Hour)
	for i := range 2048 {
		if got := fakeAt([]kdfEpoch{{KDF: strong}, {KDF: weak, Since: t0}}, picks(i), later); got != strong {
			t.Fatalf("moved to a weaker policy: %+v", got)
		}
		if got := fakeAt([]kdfEpoch{{KDF: pb2}, {KDF: pb, Since: t0}}, picks(i), later); got != pb2 {
			t.Fatalf("fewer PBKDF2 passes are no re-key in the client: %+v", got)
		}
		// less memory but more passes: weaker somewhere, so no re-key
		if got := fakeAt([]kdfEpoch{{KDF: weak}, {KDF: vaultcrypto.KDF{Alg: "argon2id", M: 32768, T: 10, P: 4}, Since: t0}}, picks(i), later); got != weak {
			t.Fatalf("moved to less memory: %+v", got)
		}
		if got := fakeAt([]kdfEpoch{{KDF: weak}, {KDF: strong, Since: t0}, {KDF: weak, Since: t0.Add(time.Hour)}}, picks(i), later); got != weak && got != strong {
			t.Fatalf("unexpected %+v", got)
		}
	}
	// a strong → weak → strong history ends where it was for everyone
	for i := range 512 {
		h := []kdfEpoch{{KDF: weak}, {KDF: strong, Since: t0}, {KDF: weak, Since: t0.Add(24 * time.Hour)}}
		before := fakeAt(h[:2], picks(i), later)
		if got := fakeAt(h, picks(i), later); got != before {
			t.Fatalf("a weaker step moved address %d: %+v → %+v", i, before, got)
		}
	}
	if !upgrades(pb, weak) || upgrades(weak, pb) || upgrades(strong, weak) || !upgrades(weak, strong) || !upgrades(pb, pb2) {
		t.Fatal("upgrades does not follow the client")
	}
}

// The history drops only changes that no longer change any answer; the
// starting settings and recent changes stay, and no address moves.
func TestKDFHistoryCut(t *testing.T) {
	a := vaultcrypto.KDF{Alg: "argon2id", M: 65536, T: 3, P: 4}
	z := vaultcrypto.KDF{Alg: "argon2id", M: 32768, T: 3, P: 4}
	t0 := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	h := []kdfEpoch{{KDF: z}, {KDF: a}}
	step := func(i int) vaultcrypto.KDF {
		return vaultcrypto.KDF{Alg: "argon2id", M: 65536 + 1024*(i+1), T: 3, P: 4}
	}
	// 40 changes an hour apart: all recent, nothing may go
	for i := range 40 {
		now := t0.Add(time.Duration(i) * time.Hour)
		h = cutKDFHistory(append(h, kdfEpoch{KDF: step(i), Since: now}), now)
	}
	if len(h) != 42 {
		t.Fatalf("recent changes were cut: %d", len(h))
	}
	// long after: older steps are redundant, answers stay the same
	late := t0.Add(200 * 24 * time.Hour)
	full := slices2(h)
	cut := cutKDFHistory(slices2(h), late)
	if len(cut) >= len(full) || cut[0].KDF != z || cut[1].KDF != a || !cut[1].Since.IsZero() || cut[len(cut)-1].KDF != step(39) {
		t.Fatalf("cut: %d of %d, %+v", len(cut), len(full), cut)
	}
	for i := range 4096 {
		for _, now := range []time.Time{late, late.Add(400 * 24 * time.Hour)} {
			if fakeAt(full, picks(i), now) != fakeAt(cut, picks(i), now) {
				t.Fatalf("address %d moved after the cut", i)
			}
		}
	}
}

func slices2(h []kdfEpoch) []kdfEpoch { return append([]kdfEpoch(nil), h...) }
