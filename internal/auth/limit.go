package auth

import (
	"context"
	"errors"
	"runtime"
	"time"
)

// Every argon2id hash takes 64 MiB and several threads. Anyone can make the
// server compute one (a sign-in needs no account), so only a few run at the
// same time; the others wait for a short while and are then refused.

// ErrBusy is returned when no slot for a password hash became free in time.
var ErrBusy = errors.New("the server is busy with other sign-ins; try again in a moment")

var (
	hashSlots = make(chan struct{}, hashSlotCount())
	// hashWait is how long a request waits for a slot (tests shorten it)
	hashWait = 5 * time.Second
)

// hashSlotCount is one per processor, at least 2 and at most 8 (512 MiB).
func hashSlotCount() int {
	return min(max(runtime.NumCPU(), 2), 8)
}

// takeSlot waits for a slot; release must be called when err is nil.
func takeSlot(ctx context.Context) (release func(), err error) {
	free := func() { <-hashSlots }
	select {
	case hashSlots <- struct{}{}:
		return free, nil
	default:
	}
	t := time.NewTimer(hashWait)
	defer t.Stop()
	select {
	case hashSlots <- struct{}{}:
		return free, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-t.C:
		return nil, ErrBusy
	}
}
