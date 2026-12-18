package store

import (
	"testing"
	"time"

	"github.com/max-zit/passzit/internal/vaultcrypto"
)

func TestKDFHistoryCutMidWalk(t *testing.T) {
	A := vaultcrypto.KDF{Alg: "argon2id", M: 19 * 1024, T: 2, P: 1}
	B := vaultcrypto.KDF{Alg: "argon2id", M: 64 * 1024, T: 2, P: 1}
	C := vaultcrypto.KDF{Alg: "argon2id", M: 32 * 1024, T: 3, P: 1}
	D := vaultcrypto.KDF{Alg: "argon2id", M: 64 * 1024, T: 3, P: 1}
	t1 := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	t2 := t1.Add(24 * time.Hour)
	now := t2.Add(fakeUpgradeSpread + 24*time.Hour)
	h := []kdfEpoch{{KDF: A}, {KDF: B, Since: t1}, {KDF: C, Since: t2}}
	h2 := cutKDFHistory(append(append([]kdfEpoch{}, h...), kdfEpoch{KDF: D, Since: now}), now)
	t.Logf("len before %d after %d", len(h)+1, len(h2))
	moved := 0
	for i := range 4096 {
		p := picks(i)
		k1, s1 := fakeFromHistory(append(append([]kdfEpoch{}, h...), kdfEpoch{KDF: D, Since: now}), p, now)
		k2, s2 := fakeFromHistory(h2, p, now)
		if k1 != k2 || !s1.Equal(s2) {
			moved++
			if moved < 3 {
				t.Logf("pick %d: %+v %v -> %+v %v", i, k1, s1, k2, s2)
			}
		}
	}
	if moved > 0 {
		t.Errorf("%d fakes changed answer at the moment of the cut", moved)
	}
}
