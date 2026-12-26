//go:build windows

package main

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"

	"github.com/max-zit/passzit/internal/connect"
)

func extraDirs() []string {
	pf, pf86 := os.Getenv("ProgramFiles"), os.Getenv("ProgramFiles(x86)")
	return []string{
		filepath.Join(os.Getenv("SystemRoot"), "System32"),
		filepath.Join(os.Getenv("SystemRoot"), "System32", "OpenSSH"),
		filepath.Join(pf, "PuTTY"), filepath.Join(pf86, "PuTTY"),
		filepath.Join(pf, "WinBox"), filepath.Join(pf86, "WinBox"),
		filepath.Join(os.Getenv("LOCALAPPDATA"), "Programs", "WinBox"),
		filepath.Join(pf, "WinSCP"), filepath.Join(pf86, "WinSCP"), filepath.Join(os.Getenv("LOCALAPPDATA"), "Programs", "WinSCP"),
		filepath.Join(pf, "TightVNC"), filepath.Join(pf86, "TightVNC"), filepath.Join(pf, "TigerVNC"), filepath.Join(pf86, "TigerVNC"),
		filepath.Join(pf, "RealVNC", "VNC Viewer"), filepath.Join(pf, "uvnc bvba", "UltraVNC"),
	}
}

// startDetached starts a program apart from the helper and from the
// browser that started it (browsers keep native hosts in a job that ends
// with them; breaking away keeps the connection open). A console program
// gets a window of its own.
func startDetached(c *exec.Cmd, console bool) (*exec.Cmd, error) {
	if console {
		return c, startConsole(c)
	}
	flags := uint32(windows.CREATE_NEW_PROCESS_GROUP | windows.DETACHED_PROCESS)
	c.SysProcAttr = &syscall.SysProcAttr{CreationFlags: flags | windows.CREATE_BREAKAWAY_FROM_JOB}
	if err := c.Start(); err == nil {
		return c, nil
	}
	// The job does not allow breaking away: start it inside.
	c2 := exec.Command(c.Path, c.Args[1:]...) // #nosec G204 -- the same checked command
	c2.Stdin = c.Stdin
	c2.SysProcAttr = &syscall.SysProcAttr{CreationFlags: flags}
	return c2, c2.Start()
}

// startConsole starts a console program in a window of its own. os/exec
// always hands its child standard handles (NUL when none are set), and the
// window then stays black: ssh neither shows anything nor takes a key. So
// the process is created here without any, and Windows connects it to its
// new console.
func startConsole(c *exec.Cmd) error {
	if c.Err != nil {
		return c.Err
	}
	app, err := windows.UTF16PtrFromString(c.Path)
	if err != nil {
		return err
	}
	line := windows.ComposeCommandLine(append([]string{c.Path}, c.Args[1:]...))
	for _, extra := range []uint32{windows.CREATE_BREAKAWAY_FROM_JOB, 0} { // a job may not allow breaking away
		var cl *uint16 // CreateProcess may write to it: a fresh one each time
		if cl, err = windows.UTF16PtrFromString(line); err != nil {
			return err
		}
		si := windows.StartupInfo{}
		si.Cb = uint32(unsafe.Sizeof(si))
		var pi windows.ProcessInformation
		if err = windows.CreateProcess(app, cl, nil, nil, false, windows.CREATE_NEW_CONSOLE|extra, nil, nil, &si, &pi); err == nil {
			_ = windows.CloseHandle(pi.Thread)
			_ = windows.CloseHandle(pi.Process)
			return nil
		}
	}
	return err
}

var (
	advapi32       = windows.NewLazySystemDLL("advapi32.dll")
	procCredWrite  = advapi32.NewProc("CredWriteW")
	procCredDelete = advapi32.NewProc("CredDeleteW")
	procCredRead   = advapi32.NewProc("CredReadW")
	procCredFree   = advapi32.NewProc("CredFree")
)

const (
	credTypeDomainPassword = 2
	credPersistSession     = 1
)

type credential struct {
	Flags              uint32
	Type               uint32
	TargetName         *uint16
	Comment            *uint16
	LastWritten        windows.Filetime
	CredentialBlobSize uint32
	CredentialBlob     *byte
	Persist            uint32
	AttributeCount     uint32
	Attributes         uintptr
	TargetAlias        *uint16
	UserName           *uint16
}

// writeCred stores a Windows credential for Remote Desktop (only for this
// logon session; removed again by the clean-up).
func writeCred(c *connect.WinCred) error {
	target, err := windows.UTF16PtrFromString(c.Target)
	if err != nil {
		return err
	}
	user, err := windows.UTF16PtrFromString(c.User)
	if err != nil {
		return err
	}
	pw, err := windows.UTF16FromString(c.Password)
	if err != nil {
		return err
	}
	pw = pw[:len(pw)-1] // without the final NUL
	blob := make([]byte, len(pw)*2)
	for i, v := range pw {
		blob[2*i], blob[2*i+1] = byte(v), byte(v>>8) // #nosec G115 -- the two bytes of a UTF-16 unit
	}
	defer func() {
		for i := range blob {
			blob[i] = 0
		}
	}()
	cred := credential{Type: credTypeDomainPassword, TargetName: target, UserName: user, Persist: credPersistSession,
		CredentialBlobSize: uint32(len(blob))} // #nosec G115 -- a password of at most 1024 characters
	if len(blob) > 0 {
		cred.CredentialBlob = &blob[0]
	}
	r, _, e := procCredWrite.Call(uintptr(unsafe.Pointer(&cred)), 0) // #nosec G103 -- the Windows API wants a pointer
	if r == 0 {
		return e
	}
	return nil
}

// savedCred tells whether the user saved a password for the target: one
// that lasts longer than this logon session, unlike those of writeCred.
func savedCred(targetName string) bool {
	t, err := windows.UTF16PtrFromString(targetName)
	if err != nil {
		return false
	}
	var c *credential
	r, _, _ := procCredRead.Call(uintptr(unsafe.Pointer(t)), credTypeDomainPassword, 0, uintptr(unsafe.Pointer(&c))) // #nosec G103 -- the Windows API wants pointers
	if r == 0 || c == nil {
		return false
	}
	defer procCredFree.Call(uintptr(unsafe.Pointer(c))) // #nosec G103 -- the Windows API wants a pointer
	return c.Persist != credPersistSession
}

// deleteCred removes a password of writeCred; one the user saved meanwhile
// ("Remember me" in Remote Desktop) stays.
func deleteCred(targetName string) {
	if savedCred(targetName) {
		return
	}
	t, err := windows.UTF16PtrFromString(targetName)
	if err != nil {
		return
	}
	_, _, _ = procCredDelete.Call(uintptr(unsafe.Pointer(t)), credTypeDomainPassword, 0) // #nosec G103 -- the Windows API wants a pointer
}

// The registry keys browsers read native-messaging hosts from (per user).
var chromeKeys = []string{
	`Software\Google\Chrome\NativeMessagingHosts\` + connect.HostName,
	`Software\Microsoft\Edge\NativeMessagingHosts\` + connect.HostName,
	`Software\Chromium\NativeMessagingHosts\` + connect.HostName,
	`Software\BraveSoftware\Brave-Browser\NativeMessagingHosts\` + connect.HostName,
}

var firefoxKey = `Software\Mozilla\NativeMessagingHosts\` + connect.HostName

func dataDir() string { return filepath.Join(os.Getenv("LOCALAPPDATA"), "PassZit") }

func registerHost(exe string, ids []string, firefox bool) error {
	if err := os.MkdirAll(dataDir(), 0o700); err != nil {
		return err
	}
	set := func(key, file string) error {
		k, _, err := registry.CreateKey(registry.CURRENT_USER, key, registry.SET_VALUE)
		if err != nil {
			return err
		}
		defer k.Close()
		return k.SetStringValue("", file)
	}
	if len(ids) > 0 {
		m, err := connect.ChromeManifest(exe, ids)
		if err != nil {
			return err
		}
		f := filepath.Join(dataDir(), "chrome-host.json")
		if err := os.WriteFile(f, m, 0o600); err != nil {
			return err
		}
		for _, k := range chromeKeys {
			if err := set(k, f); err != nil {
				return err
			}
		}
	}
	if firefox {
		m, err := connect.FirefoxManifest(exe)
		if err != nil {
			return err
		}
		f := filepath.Join(dataDir(), "firefox-host.json")
		if err := os.WriteFile(f, m, 0o600); err != nil {
			return err
		}
		if err := set(firefoxKey, f); err != nil {
			return err
		}
	}
	return nil
}

func unregisterHost() error {
	var errs []error
	for _, k := range append(append([]string(nil), chromeKeys...), firefoxKey) {
		if err := registry.DeleteKey(registry.CURRENT_USER, k); err != nil && !errors.Is(err, registry.ErrNotExist) && !errors.Is(err, windows.ERROR_FILE_NOT_FOUND) {
			errs = append(errs, err)
		}
	}
	_ = os.Remove(filepath.Join(dataDir(), "chrome-host.json"))
	_ = os.Remove(filepath.Join(dataDir(), "firefox-host.json"))
	return errors.Join(errs...)
}
