package main

import (
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/max-zit/passzit/internal/vaultcrypto"
)

// The findings of the reviews of 2026-12-30 and 2027-01-01.

// F5: a save refused because of a new vault key is not repeated with a key
// nobody accepted here, before the device is changed or after.
func TestNewKeyAfterConflict(t *testing.T) {
	for _, at := range []int{1, 2} { // the first save: before the device; the second: after
		dev := startDevice(t, "admin", "Old-Pass-1")
		s := startServer(t, "shared", dev)
		if err := s.c.acceptVault(testVault, s.key); err != nil {
			t.Fatal(err)
		}
		swapped, puts := false, 0
		s.put = func(_ int, w http.ResponseWriter) bool {
			puts++
			if puts != at {
				if swapped {
					t.Errorf("save %d: sealed with the other key", at)
				}
				return false
			}
			swapped = true
			s.key = vaultcrypto.Random(32)
			s.revision++
			w.WriteHeader(http.StatusConflict)
			_, _ = w.Write([]byte(`{"error":"stale_key","message":"x"}`))
			return true
		}
		out, err := rotateOut(t, testItem)
		if err == nil {
			t.Fatalf("save %d: no error: %s", at, out)
		}
		if changed := dev.password() != "Old-Pass-1"; changed != (at == 2) {
			t.Errorf("save %d: device changed: %v", at, changed)
		}
		if at == 2 && !strings.Contains(out+err.Error(), "the device has the NEW password") {
			t.Errorf("save %d: %s %v", at, out, err)
		}
	}
}

// W9: codes as the web vault makes them, or an error.
func TestTOTPRules(t *testing.T) {
	now := time.Unix(1111111109, 0)
	const key = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
	want := map[string]string{
		key: "081804", "gezd-gnbv gy3t-qojq-gezd-gnbv-gy3t-qojq=": "081804", // RFC 6238
		"OTPAUTH://TOTP/x?digits=8&secret=" + key: "07081804",
	}
	for k, w := range want {
		if c, err := totpNow(k, now); err != nil || c != w {
			t.Errorf("%s: %q %v", k, c, err)
		}
	}
	a, _ := totpNow("otpauth://totp/x?algorithm=SHA256&secret="+key, now)
	if b, err := totpNow("otpauth://totp/x?algorithm=sha-256&secret="+key, now); err != nil || a != b || a == want[key] {
		t.Errorf("SHA-256: %q %q %v", a, b, err)
	}
	for _, k := range []string{"", "GEZDGNBV", "otpauth://hotp/x?secret=" + key, "otpauth://totp/x?algorithm=MD5&secret=" + key, "otpauth://totp/x?digits=9&secret=" + key, "otpauth://totp/x?period=5&secret=" + key, "not a key"} {
		if c, err := totpNow(k, now); err == nil {
			t.Errorf("%q gave %s", k, c)
		}
	}
}

// W7: the configuration is replaced whole, and a damaged one names its file.
func TestConfigReplaced(t *testing.T) {
	d := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", d)
	t.Setenv("APPDATA", d)
	t.Setenv("HOME", d)
	c := &config{Server: "s", Token: "t"}
	for range 2 {
		if err := c.save(); err != nil {
			t.Fatal(err)
		}
	}
	p, err := configPath()
	if err != nil {
		t.Fatal(err)
	}
	if got, err := loadConfig(); err != nil || got.Token != "t" {
		t.Fatalf("%+v %v", got, err)
	}
	if st, err := os.Stat(p); err != nil || (os.PathSeparator == '/' && st.Mode().Perm() != 0o600) {
		t.Fatalf("%v %v", st, err)
	}
	_ = os.Truncate(p, 20)
	if _, err := loadConfig(); err == nil || !strings.Contains(err.Error(), p) {
		t.Fatalf("damaged: %v", err)
	}
}
