package store

import "testing"

// The rotation request of a vault follows its size: a large vault can be
// re-keyed, a small one gets a small limit, none goes past the cap.
func TestRotationLimit(t *testing.T) {
	// an empty vault: room for the name and the member keys only
	if got := rotationLimit(0, 0, 1); got != 1<<20+1024 {
		t.Fatalf("empty vault: %d", got)
	}
	// 100 items of 2,000 bytes: far below the former 64 MB floor
	if got := rotationLimit(100, 100*2000, 5); got != 1<<20+5*1024+100*2000+100*2000/4+100*1024 || got > 2<<20 {
		t.Fatalf("small vault: %d", got)
	}
	// 2,000 items of 60 KB: about 120 MB sealed again
	items, size := 2000, int64(2000*60<<10)
	got := rotationLimit(items, size, 30)
	if need := size + int64(items)*200 + 30*600; got < need || got > maxRotationRequest {
		t.Fatalf("large vault: limit %d, request about %d", got, need)
	}
	// never more than every item at its largest
	if got := rotationLimit(10, 10*MaxItemData*3, 1); got != 1<<20+1024+10*(MaxItemData+256) {
		t.Fatalf("limited by the largest items: %d", got)
	}
	// the most items at the largest size: the cap
	if got := rotationLimit(MaxItems, int64(MaxItems)*MaxItemData, 500); got != maxRotationRequest {
		t.Fatalf("full vault: %d", got)
	}
}
