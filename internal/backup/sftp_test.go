package backup

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"path"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

// sftpServer is a small SFTP server on localhost with its files in memory.
type sftpServer struct {
	mu    sync.Mutex
	files map[string][]byte
	// hang makes it silent when a request of this type comes.
	hang byte
}

func startSFTP(t *testing.T, srv *sftpServer) SFTP {
	t.Helper()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(key)
	if err != nil {
		t.Fatal(err)
	}
	cfg := &ssh.ServerConfig{PasswordCallback: func(c ssh.ConnMetadata, p []byte) (*ssh.Permissions, error) {
		if c.User() == "u" && string(p) == "pw" {
			return nil, nil
		}
		return nil, errors.New("no")
	}}
	cfg.AddHostKey(signer)
	c := listen(t, func(nc net.Conn) {
		_, chans, reqs, err := ssh.NewServerConn(nc, cfg)
		if err != nil {
			return
		}
		go ssh.DiscardRequests(reqs)
		for nch := range chans {
			ch, creqs, err := nch.Accept()
			if err != nil {
				return
			}
			go func() {
				for r := range creqs {
					_ = r.Reply(r.Type == "subsystem", nil)
				}
			}()
			go srv.serve(ch)
		}
	})
	c.HostKey = ssh.FingerprintSHA256(signer.PublicKey())
	return c
}

// listen accepts connections on localhost until the test ends.
func listen(t *testing.T, handle func(net.Conn)) SFTP {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			nc, err := ln.Accept()
			if err != nil {
				return
			}
			t.Cleanup(func() { _ = nc.Close() })
			go handle(nc)
		}
	}()
	return SFTP{Host: "127.0.0.1", Port: ln.Addr().(*net.TCPAddr).Port, User: "u", Password: "pw", Dir: "b", HostKey: "SHA256:none"}
}

func (s *sftpServer) serve(ch ssh.Channel) {
	listed := false
	for {
		var h [5]byte
		if _, err := io.ReadFull(ch, h[:]); err != nil {
			return
		}
		p := make([]byte, binary.BigEndian.Uint32(h[:4])-1)
		if _, err := io.ReadFull(ch, p); err != nil {
			return
		}
		typ := h[4]
		if s.hang != 0 && typ == s.hang {
			continue
		}
		answer := func(typ byte, body []byte) {
			b := binary.BigEndian.AppendUint32(nil, uint32(len(body)+1))
			_, _ = ch.Write(append(append(b, typ), body...))
		}
		if typ == fxpInit {
			answer(fxpVersion, binary.BigEndian.AppendUint32(nil, 3))
			continue
		}
		id, r := p[:4], bytes.NewReader(p[4:])
		status := func(code uint32) {
			b := binary.BigEndian.AppendUint32(slices.Clone(id), code)
			answer(fxpStatus, appendString(appendString(b, ""), ""))
		}
		name, _ := readString(r) // a path, or the handle, which is the path
		s.mu.Lock()
		switch typ {
		case fxpOpen:
			s.files[name] = nil
			answer(fxpHandle, appendString(slices.Clone(id), name))
		case fxpOpendir:
			listed = false
			answer(fxpHandle, appendString(slices.Clone(id), name))
		case fxpWrite:
			_, _ = r.Seek(8, io.SeekCurrent)
			data, _ := readString(r)
			s.files[name] = append(s.files[name], data...)
			status(fxOK)
		case fxpReaddir:
			if listed {
				status(fxEOF)
				break
			}
			listed = true
			b := binary.BigEndian.AppendUint32(slices.Clone(id), uint32(len(s.files)))
			for f := range s.files {
				b = appendString(appendString(b, path.Base(f)), "long name")
				b = binary.BigEndian.AppendUint32(b, 0)
			}
			answer(fxpName, b)
		case fxpRemove:
			if _, ok := s.files[name]; !ok {
				status(2)
				break
			}
			delete(s.files, name)
			status(fxOK)
		case fxpRename:
			to, _ := readString(r)
			s.files[to] = s.files[name]
			delete(s.files, name)
			status(fxOK)
		default:
			status(fxOK)
		}
		s.mu.Unlock()
	}
}

func (s *sftpServer) names() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []string
	for f := range s.files {
		out = append(out, path.Base(f))
	}
	slices.Sort(out)
	return out
}

// limits shortens the time limits for one test.
func limits(t *testing.T, hello, stall, upload time.Duration) {
	h, s, u := sftpHello, sftpStall, sftpUpload
	sftpHello, sftpStall, sftpUpload = hello, stall, upload
	t.Cleanup(func() { sftpHello, sftpStall, sftpUpload = h, s, u })
}

const thisServer = "1a2b3c4d-0000-4000-8000-000000000000"

func TestUploadSFTPSharedFolder(t *testing.T) {
	srv := &sftpServer{files: map[string][]byte{}}
	c := startSFTP(t, srv)
	other := "passzit-backup-99999999-20261201-020000.pzb" // digits only, like a date
	srv.files["b/"+other] = []byte("other")
	srv.files["b/passzit-backup-20261130-020000.pzb"] = []byte("whose?")
	srv.files["b/holiday.jpg"] = nil
	data := bytes.Repeat([]byte("0123456789"), 100_000) // more than the window
	for _, day := range []string{"02", "03", "04"} {
		if err := UploadSFTP(t.Context(), c, "passzit-backup-202612"+day+"-020000.pzb", thisServer, 2, bytes.NewReader(data)); err != nil {
			t.Fatal(err)
		}
	}
	want := []string{"holiday.jpg", "passzit-backup-1a2b3c4d-20261203-020000.pzb", "passzit-backup-1a2b3c4d-20261204-020000.pzb", "passzit-backup-20261130-020000.pzb", other}
	if got := srv.names(); !slices.Equal(got, want) {
		t.Fatalf("folder %v", got)
	}
	srv.mu.Lock()
	same := bytes.Equal(srv.files["b/"+want[2]], data)
	srv.mu.Unlock()
	if !same {
		t.Fatal("the copy differs")
	}
	if _, err := TestSFTP(t.Context(), c); err != nil || len(srv.names()) != len(want) {
		t.Fatalf("test: %v %v", err, srv.names())
	}
}

func TestPruneRemote(t *testing.T) {
	const p, cur = "passzit-backup-", "passzit-backup-1a2b3c4d-20261210-020000.pzb"
	for name, c := range map[string]struct{ names, want []string }{
		"old names are ours when alone": {
			[]string{cur, p + "20261208-020000.pzb", p + "20261209-020000.pzb", p + "1a2b3c4d-20261207-020000.pzb"},
			[]string{p + "1a2b3c4d-20261207-020000.pzb", p + "20261208-020000.pzb"}},
		"another server": {
			[]string{cur, p + "20261208-020000.pzb", p + "20261209-020000.pzb", p + "ffffffff-20261201-020000.pzb"}, nil},
		"another server's first copy still running": {
			[]string{cur, p + "20261208-020000.pzb", p + "20261209-020000.pzb", p + "ffffffff-20261210-020000.pzb.part"}, nil},
		"unfinished copies": {
			[]string{cur, p + "1a2b3c4d-20261208-020000.pzb.part", p + "1a2b3c4d-20261210-015900.pzb.part", p + "20261201-020000.pzb.part"},
			[]string{p + "1a2b3c4d-20261208-020000.pzb.part"}},
		"other files": {[]string{cur, p + "a.pzb", p + "b.pzb", p + "c.pzb", "x"}, nil},
	} {
		if got := pruneRemote(c.names, cur, 2); !slices.Equal(got, c.want) {
			t.Errorf("%s: removes %v, want %v", name, got, c.want)
		}
	}
	for _, bad := range []string{"", "short", "ABCDEFGH-1"} {
		if n, err := RemoteName("passzit-backup-20261210-020000.pzb", bad); err == nil {
			t.Errorf("id %q made %q", bad, n)
		}
	}
}

// ends runs f, which must fail within a few seconds.
func ends(t *testing.T, want string, f func() error) {
	t.Helper()
	done := make(chan error, 1)
	go func() { done <- f() }()
	select {
	case err := <-done:
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Fatalf("error %v, want %q", err, want)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("still waiting for the silent server")
	}
}

func TestSilentSFTPServer(t *testing.T) {
	const name = "passzit-backup-20261210-020000.pzb"
	up := func(ctx context.Context, c SFTP) func() error {
		return func() error {
			return UploadSFTP(ctx, c, name, thisServer, 2, bytes.NewReader(make([]byte, 5<<20)))
		}
	}
	silent := func(net.Conn) {}
	t.Run("never a word", func(t *testing.T) {
		limits(t, 300*time.Millisecond, time.Minute, time.Minute)
		ends(t, "stopped answering", up(t.Context(), listen(t, silent)))
	})
	t.Run("cancelled during the sign-in", func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		time.AfterFunc(200*time.Millisecond, cancel)
		ends(t, "was ended", up(ctx, listen(t, silent)))
	})
	t.Run("no SFTP hello", func(t *testing.T) {
		limits(t, 500*time.Millisecond, time.Minute, time.Minute)
		c := startSFTP(t, &sftpServer{files: map[string][]byte{}, hang: fxpInit})
		ends(t, "stopped answering", up(t.Context(), c))
	})
	t.Run("in the middle of the upload", func(t *testing.T) {
		limits(t, 5*time.Second, 300*time.Millisecond, time.Minute)
		c := startSFTP(t, &sftpServer{files: map[string][]byte{}, hang: fxpWrite})
		ends(t, "stopped answering", up(t.Context(), c))
	})
	t.Run("the whole copy", func(t *testing.T) {
		limits(t, 5*time.Second, time.Minute, time.Second)
		c := startSFTP(t, &sftpServer{files: map[string][]byte{}, hang: fxpWrite})
		ends(t, "took too long", up(t.Context(), c))
	})
}
