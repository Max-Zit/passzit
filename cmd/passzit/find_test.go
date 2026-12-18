package main

import (
	"errors"
	"strings"
	"testing"
)

// An id prefix shared by several items picks none of them, and short ids
// (from a strange server) do not crash the list.
func TestFindAmbiguousPrefix(t *testing.T) {
	mk := func(id, name string) item {
		it := item{ID: id}
		it.Data.Name = name
		return it
	}
	items := []item{mk("abcdef01-1111", "Router"), mk("abcdef01-2222", "Switch"), mk("12345678-3333", "Firewall"), mk("x", "Short")}
	if _, err := find(items, "abcdef01"); err == nil || !strings.Contains(err.Error(), "2 items have ids starting with") {
		t.Fatalf("ambiguous prefix: %v", err)
	}
	if it, err := find(items, "abcdef01-2"); err != nil || it.Data.Name != "Switch" {
		t.Fatalf("longer prefix: %+v %v", it, err)
	}
	if it, err := find(items, "12345678"); err != nil || it.Data.Name != "Firewall" {
		t.Fatalf("unique prefix: %+v %v", it, err)
	}
	if it, err := find(items, "x"); err != nil || it.Data.Name != "Short" {
		t.Fatalf("full short id: %+v %v", it, err)
	}
	if shortID("x") != "x" || shortID("abcdef01-1111") != "abcdef01" {
		t.Fatal("shortID")
	}
}

// What a device answers (and a host name from a shared item) reaches the
// terminal without escape sequences.
func TestFailLineSafe(t *testing.T) {
	got := failLine("router", errors.New("the device refused the change: exit 1 \x1b]0;owned\x07\x1b[2J done\nnext"))
	if strings.ContainsAny(got, "\x1b\x07\n") || !strings.HasPrefix(got, "router: the device refused") {
		t.Fatalf("failLine = %q", got)
	}
}
