package backup

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type fakeDB string

func (f fakeDB) Dump(_ context.Context, w io.Writer) error {
	_, err := io.WriteString(w, string(f))
	return err
}

func TestCreateRestore(t *testing.T) {
	for _, pass := range []string{"", "correct horse battery"} {
		src := t.TempDir()
		_ = os.WriteFile(filepath.Join(src, "secret.key"), []byte("KEY"), 0o600)
		_ = os.MkdirAll(filepath.Join(src, "tls"), 0o700)
		_ = os.WriteFile(filepath.Join(src, "tls", "console.key"), []byte("AGENT"), 0o600)
		_ = os.MkdirAll(filepath.Join(src, "logs"), 0o700)
		_ = os.WriteFile(filepath.Join(src, "logs", "server.log"), []byte("not in a backup"), 0o600)
		big := strings.Repeat("database rows ", 20000) // several encryption chunks
		var buf bytes.Buffer
		m, err := Create(context.Background(), fakeDB(big), src, t.TempDir(), "0.11.0", pass, &buf)
		if err != nil {
			t.Fatal(err)
		}
		if len(m.Files) != 2 {
			t.Fatalf("files %v", m.Files)
		}
		if pass != "" {
			if bytes.Contains(buf.Bytes(), []byte("AGENT")) || !bytes.HasPrefix(buf.Bytes(), []byte(encMagic)) {
				t.Fatal("not encrypted")
			}
			if _, err := Inspect(bytes.NewReader(buf.Bytes()), "wrong"); !errors.Is(err, ErrPassphrase) {
				t.Fatalf("wrong passphrase: %v", err)
			}
			var gotDB string
			_, err := Restore(context.Background(), bytes.NewReader(buf.Bytes()[:buf.Len()-100]), pass, t.TempDir(), func(_ context.Context, r io.Reader) error {
				b, err := io.ReadAll(r)
				gotDB = string(b)
				return err
			})
			if err == nil {
				t.Fatalf("a cut file restored (%d bytes of database)", len(gotDB))
			}
		}
		dst := t.TempDir()
		var gotDB string
		m2, err := Restore(context.Background(), bytes.NewReader(buf.Bytes()), pass, dst, func(_ context.Context, r io.Reader) error {
			b, err := io.ReadAll(r)
			gotDB = string(b)
			return err
		})
		if err != nil {
			t.Fatal(err)
		}
		if gotDB != big || m2.ServerVersion != "0.11.0" {
			t.Fatal("database or manifest differ")
		}
		if b, _ := os.ReadFile(filepath.Join(dst, "tls", "console.key")); string(b) != "AGENT" {
			t.Fatal("tls file not restored")
		}
		if _, err := os.Stat(filepath.Join(dst, "logs")); err == nil {
			t.Fatal("logs restored")
		}
	}
}

// A cut or damaged backup must change nothing: the database is restored
// only after the whole file was read and checked, so the server never ends
// up with the new database and the old secret key.
func TestDamagedBackupChangesNothing(t *testing.T) {
	for _, pass := range []string{"", "correct horse battery"} {
		src := t.TempDir()
		_ = os.WriteFile(filepath.Join(src, "secret.key"), []byte("NEW KEY"), 0o600)
		_ = os.MkdirAll(filepath.Join(src, "tls"), 0o700)
		// incompressible, so the cut falls into the files after the database
		rnd := make([]byte, 200<<10)
		for i := range rnd {
			rnd[i] = byte(i*7919 + i/251)
		}
		_ = os.WriteFile(filepath.Join(src, "tls", "console.crt"), rnd, 0o600)
		var buf bytes.Buffer
		if _, err := Create(context.Background(), fakeDB("rows"), src, t.TempDir(), "0.9.11", pass, &buf); err != nil {
			t.Fatal(err)
		}
		damaged := map[string][]byte{"cut": buf.Bytes()[:buf.Len()-2000]}
		if pass == "" {
			// a changed byte near the end: only the gzip checksum notices
			flip := bytes.Clone(buf.Bytes())
			flip[len(flip)-12] ^= 0xff
			damaged["changed"] = flip
		}
		for name, b := range damaged {
			dst := t.TempDir()
			_ = os.WriteFile(filepath.Join(dst, "secret.key"), []byte("OLD KEY"), 0o600)
			called := false
			_, err := Restore(context.Background(), bytes.NewReader(b), pass, dst, func(context.Context, io.Reader) error {
				called = true
				return nil
			})
			if err == nil || called {
				t.Fatalf("%s (passphrase %v): err %v, database restored %v", name, pass != "", err, called)
			}
			if k, _ := os.ReadFile(filepath.Join(dst, "secret.key")); string(k) != "OLD KEY" {
				t.Fatalf("%s: secret key changed", name)
			}
			left, _ := filepath.Glob(filepath.Join(dst, "*.restore"))
			tmp, _ := filepath.Glob(filepath.Join(dst, ".restore-db-*"))
			if len(left)+len(tmp) > 0 {
				t.Fatalf("%s: left %v %v", name, left, tmp)
			}
		}
	}
	// A failing database restore keeps the old files too.
	src := t.TempDir()
	_ = os.WriteFile(filepath.Join(src, "secret.key"), []byte("NEW KEY"), 0o600)
	var buf bytes.Buffer
	if _, err := Create(context.Background(), fakeDB("rows"), src, t.TempDir(), "0.9.11", "", &buf); err != nil {
		t.Fatal(err)
	}
	dst := t.TempDir()
	_ = os.WriteFile(filepath.Join(dst, "secret.key"), []byte("OLD KEY"), 0o600)
	if _, err := Restore(context.Background(), &buf, "", dst, func(context.Context, io.Reader) error { return errors.New("db down") }); err == nil {
		t.Fatal("restored without a database")
	}
	if k, _ := os.ReadFile(filepath.Join(dst, "secret.key")); string(k) != "OLD KEY" {
		t.Fatal("secret key changed after a failed database restore")
	}
}

func TestSafeRel(t *testing.T) {
	for p, ok := range map[string]bool{"secret.key": true, "tls/console.key": true, "library/a/b.msi": false,
		"../etc/passwd": false, "tls/../../x": false, "/etc/passwd": false, "logs/x": false, "tls\\x": false, "": false} {
		if safeRel(p) != ok {
			t.Errorf("safeRel(%q) = %v", p, !ok)
		}
	}
}

// An unencrypted backup is not restored with a passphrase: the console
// writes only encrypted ones, so it is another file in its place.
func TestUnencryptedWithPassphraseRefused(t *testing.T) {
	src := t.TempDir()
	_ = os.WriteFile(filepath.Join(src, "secret.key"), []byte("KEY"), 0o600)
	var buf bytes.Buffer
	if _, err := Create(context.Background(), fakeDB("rows"), src, t.TempDir(), "0.9.13", "", &buf); err != nil {
		t.Fatal(err)
	}
	called := false
	_, err := Restore(context.Background(), bytes.NewReader(buf.Bytes()), "the passphrase", t.TempDir(), func(context.Context, io.Reader) error {
		called = true
		return nil
	})
	if !errors.Is(err, ErrNotEncrypted) || called {
		t.Fatalf("err %v, database restored %v", err, called)
	}
}

// A backup with two entries for one file is refused before the database
// is restored (the second rename failed only after it).
func TestDuplicateEntryRefused(t *testing.T) {
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	now := time.Now()
	raw, _ := json.Marshal(Manifest{Format: 1, Product: "PassZit", Files: []string{"secret.key"}})
	for _, e := range []struct{ name, body string }{{manifestName, string(raw)}, {databaseName, "rows"}, {"files/secret.key", "ONE"}, {"files/secret.key", "TWO"}} {
		if err := addBytes(tw, e.name, []byte(e.body), now); err != nil {
			t.Fatal(err)
		}
	}
	_ = tw.Close()
	_ = gz.Close()
	dst := t.TempDir()
	called := false
	_, err := Restore(context.Background(), &buf, "", dst, func(context.Context, io.Reader) error {
		called = true
		return nil
	})
	if err == nil || !strings.Contains(err.Error(), "twice") || called {
		t.Fatalf("err %v, database restored %v", err, called)
	}
	if left, _ := filepath.Glob(filepath.Join(dst, "*.restore")); len(left) > 0 {
		t.Fatalf("left %v", left)
	}
}

// secret.key and the certificates may be links to mounted secrets (Docker,
// Kubernetes): the backup holds the files they point to; a broken link
// fails the backup instead of leaving the file out.
func TestLinkedDataFiles(t *testing.T) {
	secrets := t.TempDir()
	_ = os.WriteFile(filepath.Join(secrets, "key"), []byte("KEY"), 0o600)
	_ = os.MkdirAll(filepath.Join(secrets, "..2026_12_18", "x"), 0o700)
	_ = os.WriteFile(filepath.Join(secrets, "..2026_12_18", "console.crt"), []byte("CRT"), 0o600)
	src := t.TempDir()
	if err := os.Symlink(filepath.Join(secrets, "key"), filepath.Join(src, "secret.key")); err != nil {
		t.Skipf("no symbolic links here: %v", err)
	}
	// Kubernetes: tls/console.crt -> ..data/console.crt -> ..2026_12_18/
	_ = os.MkdirAll(filepath.Join(src, "tls"), 0o700)
	_ = os.Rename(filepath.Join(secrets, "..2026_12_18"), filepath.Join(src, "tls", "..2026_12_18"))
	if err := os.Symlink("..2026_12_18", filepath.Join(src, "tls", "..data")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join("..data", "console.crt"), filepath.Join(src, "tls", "console.crt")); err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	m, err := Create(context.Background(), fakeDB("rows"), src, t.TempDir(), "0.9.13", "", &buf)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(m.Files, ",") != "secret.key,tls/console.crt" {
		t.Fatalf("files %v", m.Files)
	}
	dst := t.TempDir()
	if _, err := Restore(context.Background(), &buf, "", dst, func(context.Context, io.Reader) error { return nil }); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(filepath.Join(dst, "tls", "console.crt")); string(b) != "CRT" {
		t.Fatalf("certificate %q", b)
	}
	_ = os.Remove(filepath.Join(secrets, "key"))
	if _, err := Create(context.Background(), fakeDB("rows"), src, t.TempDir(), "0.9.13", "", io.Discard); err == nil {
		t.Fatal("a broken link was left out silently")
	}
}
