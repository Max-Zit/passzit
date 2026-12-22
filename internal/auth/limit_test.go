package auth

import (
	"context"
	"errors"
	"testing"
	"time"
)

// With all slots taken a hash waits, then gives up with ErrBusy; a freed
// slot is used, and an unknown address answers like a known one.
func TestHashSlots(t *testing.T) {
	old := hashWait
	hashWait = 50 * time.Millisecond
	defer func() { hashWait = old }()
	h, err := HashPassword(t.Context(), "correct horse battery")
	if err != nil {
		t.Fatal(err)
	}
	var free []func()
	for range cap(hashSlots) {
		f, err := takeSlot(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		free = append(free, f)
	}
	if _, err := VerifyPassword(t.Context(), h, "correct horse battery"); !errors.Is(err, ErrBusy) {
		t.Fatalf("no free slot: %v", err)
	}
	if err := BurnTime(t.Context(), "x"); !errors.Is(err, ErrBusy) {
		t.Fatalf("unknown address, no free slot: %v", err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := HashPassword(ctx, "x"); !errors.Is(err, context.Canceled) {
		t.Fatalf("a request that ended still waits: %v", err)
	}
	hashWait = 10 * time.Second
	go func() { time.Sleep(20 * time.Millisecond); free[0]() }()
	if ok, err := VerifyPassword(t.Context(), h, "correct horse battery"); !ok || err != nil {
		t.Fatalf("freed slot: %v %v", ok, err)
	}
	for _, f := range free[1:] {
		f()
	}
	if len(hashSlots) != 0 {
		t.Fatalf("%d slots still taken", len(hashSlots))
	}
}
