// passzit is the command-line client of a PassZit server: sign in once,
// unlock for a shell session, then read logins in scripts — everything is
// decrypted on this computer, like in the browser.
//
//	passzit login --server https://vault.example.com --email me@example.com
//	export PASSZIT_SESSION="$(passzit unlock --raw)"
//	passzit list github
//	passzit get password "GitHub"
//	passzit get totp "GitHub"
//	passzit generate --length 24
//	passzit lock
//
// The device token (like a browser extension's) and, while unlocked, the
// account key sealed with the session key are stored in the user's config
// directory (passzit/cli.json, readable only by the user). Without
// PASSZIT_SESSION the commands ask for the master password.
package main

import (
	"bufio"
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1" // #nosec G505 -- TOTP (RFC 6238) uses HMAC-SHA1 by default
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base32"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"hash"
	"io"
	"math/big"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"

	"golang.org/x/term"

	"github.com/max-zit/passzit"
	"github.com/max-zit/passzit/internal/vaultcrypto"
)

var version = "dev"

const usage = `PassZit command line client %s

  passzit login [--server URL] [--email ADDRESS]   sign this computer in (once)
  passzit unlock [--raw]                           unlock for a shell session (prints PASSZIT_SESSION)
  passzit lock                                     forget the session key
  passzit list [TEXT]                              list items, optionally only matching TEXT
  passzit get password|username|totp|notes|url|item NAME-OR-ID [--login USER]
  passzit generate [--length N] [--words N]        a new password or passphrase
  passzit rotate NAME-OR-ID [--login USER] | --due [--dry-run]
                                                   change device passwords over SSH and save them
  passzit rotate --accept-vaults                   choose the shared vaults rotate --due may work in (asked once per vault)
  passzit status                                   server, account, locked or not
  passzit logout                                   sign this computer out
  passzit licenses                                 the license of PassZit and of its libraries

--login picks one of several sign-ins of an item by its user name; kind and
address can be added to it (ssh:admin, web:admin@10.0.0.1:8443).
Without PASSZIT_SESSION the commands ask for the master password.
`

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintf(os.Stderr, usage, version)
		os.Exit(2)
	}
	cmd, args := os.Args[1], os.Args[2:]
	var err error
	switch cmd {
	case "login":
		err = cmdLogin(args)
	case "unlock":
		err = cmdUnlock(args)
	case "lock":
		err = cmdLock()
	case "list":
		err = cmdList(args)
	case "get":
		err = cmdGet(args)
	case "generate":
		err = cmdGenerate(args)
	case "rotate":
		err = cmdRotate(args)
	case "status":
		err = cmdStatus()
	case "logout":
		err = cmdLogout()
	case "licenses", "--licenses":
		fmt.Println(passzit.Notices())
	case "version", "--version":
		fmt.Println(version)
	case "help", "-h", "--help":
		fmt.Printf(usage, version)
	default:
		err = fmt.Errorf("unknown command %q (passzit help)", cmd)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "passzit:", safe(err.Error(), true))
		os.Exit(1)
	}
}

// ---- configuration

type config struct {
	Server string `json:"server"`
	Email  string `json:"email"`
	Token  string `json:"token"`
	Device string `json:"device"`
	// SessionKey is the account key sealed with PASSZIT_SESSION.
	SessionKey string `json:"session_key,omitempty"` // #nosec G117 -- sealed; useless without PASSZIT_SESSION
	// KDF is the strongest key derivation each account ("server|e-mail")
	// had here: a server that later asks for a weaker one would get a
	// value that is easier to guess the master password from.
	KDF map[string]vaultcrypto.KDF `json:"kdf,omitempty"`
	// VaultsOK are the marks of the shared vaults passzit rotate may work
	// in (vaultMark): each was accepted once on this computer.
	VaultsOK []string `json:"vaults_ok,omitempty"`
}

func (c *config) knowsKDF(server, email string) bool {
	_, ok := c.KDF[server+"|"+strings.ToLower(strings.TrimSpace(email))]
	return ok
}

// askWeakKDF: at the first sign-in there is nothing to compare with, so
// something weaker than PassZit uses by itself is said, and asked where
// somebody can answer.
func askWeakKDF(first bool, k vaultcrypto.KDF) error {
	if !first || !vaultcrypto.Upgrades(k, vaultcrypto.DefaultKDF) {
		return nil
	}
	fmt.Fprintf(os.Stderr, "Warning: the server asks for a weaker protection of the master password than PassZit uses by itself (%s, memory %d KiB, %d passes). That is right only when your administrator set it so.\n", k.Alg, k.M, k.T)
	if !term.IsTerminal(int(os.Stdin.Fd())) { // #nosec G115 -- a file descriptor
		return nil
	}
	a, err := prompt("Go on? [y/N] ")
	if err != nil {
		return err
	}
	if a = strings.ToLower(a); a != "y" && a != "yes" {
		return errors.New("stopped: the master password was not used")
	}
	return nil
}

// checkKDF refuses a key derivation weaker than the account had before,
// and remembers a stronger one (saved with the configuration).
func (c *config) checkKDF(server, email string, k vaultcrypto.KDF) error {
	id := server + "|" + strings.ToLower(strings.TrimSpace(email))
	have, known := c.KDF[id]
	if known && have.Stronger(k) {
		p, _ := configPath()
		return fmt.Errorf("the server asks for a weaker key derivation than before, so the master password was not used. If your administrator changed this on purpose, remove the entry %q under \"kdf\" in %s", id, p)
	}
	if !known || k.Stronger(have) {
		if c.KDF == nil {
			c.KDF = map[string]vaultcrypto.KDF{}
		}
		c.KDF[id] = k
	}
	return nil
}

func configPath() (string, error) {
	d, err := os.UserConfigDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(d, "passzit", "cli.json"), nil
}

func loadConfig() (*config, error) {
	p, err := configPath()
	if err != nil {
		return nil, err
	}
	c := &config{}
	b, err := os.ReadFile(p) // #nosec G304 -- the user's own config file
	if errors.Is(err, os.ErrNotExist) {
		return c, nil
	}
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(b, c); err != nil {
		return nil, fmt.Errorf("the settings file %s is damaged (%w): remove it and sign in again", p, err)
	}
	return c, nil
}

func (c *config) save() error {
	p, err := configPath()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		return err
	}
	b, _ := json.MarshalIndent(c, "", "  ") // #nosec G117 -- the session key is sealed, the file readable only by the user
	return replaceFile(p, b)                // (a full disk must not leave half a file: no command would run)
}

// ---- server API

type apiError struct {
	Status  int
	Code    string
	Message string
}

// maxAnswer bounds what is read from the server.
const maxAnswer = 1 << 30

func (e *apiError) Error() string { return e.Message }

func call(server, token, method, path string, body, out any) error {
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, strings.TrimRight(server, "/")+path, rd)
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "passzit-cli/"+version)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := (&http.Client{Timeout: 60 * time.Second}).Do(req) // #nosec G704 -- the server the user signed in to
	if err != nil {
		return fmt.Errorf("the server cannot be reached: %w", err)
	}
	defer resp.Body.Close()
	// all items of a user in one answer (their limit is set by the policy)
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxAnswer+1))
	if err != nil {
		return fmt.Errorf("the answer of the server broke off: %w", err)
	}
	if len(raw) > maxAnswer {
		return errors.New("the answer of the server is too large (more than 1 GB)")
	}
	if resp.StatusCode >= 300 {
		var e struct {
			Error   string `json:"error"`
			Message string `json:"message"`
		}
		_ = json.Unmarshal(raw, &e)
		msg := e.Message
		if msg == "" {
			msg = e.Error
		}
		if msg == "" {
			msg = resp.Status
		}
		if resp.StatusCode == http.StatusUnauthorized && token != "" {
			msg += " (sign in again: passzit login)"
		}
		return &apiError{resp.StatusCode, e.Error, msg}
	}
	if out != nil {
		return json.Unmarshal(raw, out)
	}
	return nil
}

// ---- prompts

var stdin = bufio.NewReader(os.Stdin)

func prompt(label string) (string, error) {
	fmt.Fprint(os.Stderr, label)
	s, err := stdin.ReadString('\n')
	if err != nil && s == "" {
		return "", err
	}
	return strings.TrimSpace(s), nil
}

func promptSecret(label string) (string, error) {
	fd := int(os.Stdin.Fd()) // #nosec G115 -- a file descriptor
	if !term.IsTerminal(fd) {
		return prompt(label)
	}
	fmt.Fprint(os.Stderr, label)
	b, err := term.ReadPassword(fd)
	fmt.Fprintln(os.Stderr)
	return string(b), err
}

// ---- keys

type account struct {
	Email             string          `json:"email"`
	PublicKey         string          `json:"public_key"`
	WrappedAccountKey string          `json:"wrapped_account_key"`
	WrappedPrivateKey string          `json:"wrapped_private_key"`
	Salt              string          `json:"salt"`
	KDF               vaultcrypto.KDF `json:"kdf"`
	HistoryCount      int             `json:"history_count"`
}

// report tells the server about a use of an item (logged for shared
// vaults, shown to their managers); failures do not matter.
func report(c *config, id, action string) {
	_ = call(c.Server, c.Token, "POST", "/api/items/"+id+"/access", map[string]string{"action": action, "via": "cli"}, nil)
}

type keys struct {
	account, private []byte
}

var b64 = base64.RawURLEncoding

func signedIn() (*config, error) {
	c, err := loadConfig()
	if err != nil {
		return nil, err
	}
	if c.Token == "" {
		return nil, errors.New("not signed in (passzit login)")
	}
	return c, nil
}

// unlockKeys opens the account key: from the session, or with the master
// password.
func unlockKeys(c *config) (*keys, error) {
	var acct account
	if err := call(c.Server, c.Token, "GET", "/api/account", nil, &acct); err != nil {
		return nil, err
	}
	var ak []byte
	if s := os.Getenv("PASSZIT_SESSION"); s != "" && c.SessionKey != "" {
		sk, err := b64.DecodeString(s)
		if err == nil {
			ak, err = vaultcrypto.Open(sk, c.SessionKey, "passzit/cli-session/v1")
		}
		if err != nil {
			return nil, errors.New("PASSZIT_SESSION does not fit (unlock again)")
		}
	} else {
		if err := c.checkKDF(c.Server, c.Email, acct.KDF); err != nil {
			return nil, err
		}
		pw, err := promptSecret("Master password: ")
		if err != nil {
			return nil, err
		}
		if ak, err = accountKeyFromPassword(&acct, pw); err != nil {
			return nil, err
		}
	}
	priv, err := vaultcrypto.Open(ak, acct.WrappedPrivateKey, vaultcrypto.AADPrivateKey())
	if err != nil {
		return nil, errors.New("the keys do not open this account")
	}
	return &keys{ak, priv}, nil
}

func accountKeyFromPassword(acct *account, password string) ([]byte, error) {
	salt, err := b64.DecodeString(acct.Salt)
	if err != nil {
		return nil, err
	}
	mk, err := vaultcrypto.MasterKey(password, salt, acct.KDF)
	if err != nil {
		return nil, err
	}
	wrap := vaultcrypto.Derive(mk, vaultcrypto.InfoWrap)
	ak, err := vaultcrypto.Open(wrap, acct.WrappedAccountKey, vaultcrypto.AADAccountKey())
	if err != nil {
		return nil, errors.New("wrong master password")
	}
	return ak, nil
}

// ---- commands

func cmdLogin(args []string) error {
	fs := flag.NewFlagSet("login", flag.ExitOnError)
	server := fs.String("server", "", "address of the PassZit server, e.g. https://vault.example.com")
	email := fs.String("email", "", "e-mail address of the account")
	_ = fs.Parse(args)
	c, err := loadConfig()
	if err != nil {
		return err
	}
	if *server == "" {
		*server = c.Server
	}
	if *server == "" {
		if *server, err = prompt("Server address: "); err != nil {
			return err
		}
	}
	u, err := url.Parse(strings.TrimSpace(*server))
	if err != nil || u.Host == "" || (u.Scheme != "https" && !(u.Scheme == "http" && (u.Hostname() == "localhost" || u.Hostname() == "127.0.0.1"))) {
		return errors.New("the server address must start with https://")
	}
	srv := u.Scheme + "://" + u.Host
	if *email == "" {
		*email = c.Email
	}
	if *email == "" {
		if *email, err = prompt("E-mail address: "); err != nil {
			return err
		}
	}
	pw, err := promptSecret("Master password: ")
	if err != nil {
		return err
	}
	var pre struct {
		KDF  vaultcrypto.KDF `json:"kdf"`
		Salt string          `json:"salt"`
	}
	if err := call(srv, "", "POST", "/api/ext/prelogin", map[string]string{"email": *email}, &pre); err != nil {
		return err
	}
	salt, err := b64.DecodeString(pre.Salt)
	if err != nil {
		return err
	}
	first := !c.knowsKDF(srv, *email)
	if err := c.checkKDF(srv, *email, pre.KDF); err != nil {
		return err
	}
	if err := askWeakKDF(first, pre.KDF); err != nil {
		return err
	}
	mk, err := vaultcrypto.MasterKey(pw, salt, pre.KDF)
	if err != nil {
		return err
	}
	host, _ := os.Hostname()
	device := "PassZit CLI on " + host + " (" + runtime.GOOS + ")"
	var res struct {
		Next  string `json:"next"`
		Token string `json:"token"`
	}
	if err := call(srv, "", "POST", "/api/ext/login", map[string]string{"email": *email, "auth": b64.EncodeToString(vaultcrypto.Derive(mk, vaultcrypto.InfoAuth)), "device": device}, &res); err != nil {
		return err
	}
	if res.Next == "2fa" {
		code, err := prompt("Code from the authenticator app: ")
		if err != nil {
			return err
		}
		if err := call(srv, res.Token, "POST", "/api/ext/login/2fa", map[string]string{"code": code}, &res); err != nil {
			return err
		}
	}
	if c.Token != "" && c.Server == srv {
		_ = call(srv, c.Token, "POST", "/api/ext/logout", nil, nil)
	}
	*c = config{Server: srv, Email: *email, Token: res.Token, Device: device, KDF: c.KDF, VaultsOK: c.VaultsOK}
	if err := c.save(); err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "Signed in to %s as %s. It shows as %q under My account → Active sessions.\n", srv, *email, device)
	return nil
}

func cmdUnlock(args []string) error {
	fs := flag.NewFlagSet("unlock", flag.ExitOnError)
	raw := fs.Bool("raw", false, "print only the session key")
	_ = fs.Parse(args)
	c, err := signedIn()
	if err != nil {
		return err
	}
	_ = os.Unsetenv("PASSZIT_SESSION")
	k, err := unlockKeys(c)
	if err != nil {
		return err
	}
	sk := vaultcrypto.Random(32)
	if c.SessionKey, err = vaultcrypto.Seal(sk, k.account, "passzit/cli-session/v1"); err != nil {
		return err
	}
	if err := c.save(); err != nil {
		return err
	}
	s := b64.EncodeToString(sk)
	if *raw {
		fmt.Println(s)
		return nil
	}
	fmt.Fprintln(os.Stderr, "Unlocked. Set this in your shell (passzit lock forgets it):")
	if runtime.GOOS == "windows" {
		fmt.Printf("$env:PASSZIT_SESSION=\"%s\"\n", s)
	} else {
		fmt.Printf("export PASSZIT_SESSION=\"%s\"\n", s)
	}
	return nil
}

func cmdLock() error {
	c, err := loadConfig()
	if err != nil {
		return err
	}
	c.SessionKey = ""
	if err := c.save(); err != nil {
		return err
	}
	fmt.Fprintln(os.Stderr, "Locked: the session key no longer opens the vault.")
	return nil
}

func cmdLogout() error {
	c, err := loadConfig()
	if err != nil {
		return err
	}
	if c.Token != "" {
		_ = call(c.Server, c.Token, "POST", "/api/ext/logout", nil, nil)
	}
	*c = config{Server: c.Server, Email: c.Email, KDF: c.KDF, VaultsOK: c.VaultsOK}
	if err := c.save(); err != nil {
		return err
	}
	fmt.Fprintln(os.Stderr, "Signed out.")
	return nil
}

func cmdStatus() error {
	c, err := loadConfig()
	if err != nil {
		return err
	}
	if c.Token == "" {
		fmt.Println("not signed in")
		return nil
	}
	state := "locked"
	if c.SessionKey != "" && os.Getenv("PASSZIT_SESSION") != "" {
		state = "unlocked (PASSZIT_SESSION)"
	}
	fmt.Printf("server  %s\naccount %s\ndevice  %s\nstate   %s\n", c.Server, c.Email, c.Device, state)
	return nil
}

// ---- items

type item struct {
	ID        string
	VaultID   string
	DeletedAt *time.Time
	Data      itemData
	Rights    string // the user's rights in the item's vault
	Personal  bool   // in the own personal vault
	Signs     []item // with several sign-ins: the item as each of them
	Sign      string // the id of that sign-in ("": the main one)
	From      string // it holds no credentials; where they are (sourceName)
}

type itemData struct {
	Type    string       `json:"type"`
	Name    string       `json:"name"`
	Notes   string       `json:"notes"`
	Login   *loginData   `json:"login"`
	Connect *connectData `json:"connect"`
}

type loginData struct {
	Username string   `json:"username"`
	Password string   `json:"password"` // #nosec G117 -- read from the opened item, never written anywhere
	URLs     []string `json:"urls"`
	TOTP     string   `json:"totp"`
}

type connectData struct {
	Tool string `json:"tool"`
	Host string `json:"host"`
	Port int    `json:"port"`
}

func loadItems(c *config, k *keys) ([]item, error) {
	var d struct {
		Vaults []struct {
			ID         string `json:"id"`
			Kind       string `json:"kind"`
			WrappedKey string `json:"wrapped_key"`
			Rights     string `json:"rights"`
		} `json:"vaults"`
		Items []struct {
			ID        string     `json:"id"`
			VaultID   string     `json:"vault_id"`
			DeletedAt *time.Time `json:"deleted_at"`
			Data      string     `json:"data"`
		} `json:"items"`
	}
	if err := call(c.Server, c.Token, "GET", "/api/sync", nil, &d); err != nil {
		return nil, err
	}
	vk := map[string][]byte{}
	rights := map[string]string{}
	personal := map[string]bool{}
	for _, v := range d.Vaults {
		rights[v.ID] = v.Rights
		personal[v.ID] = v.Kind == "personal"
		var key []byte
		var err error
		if v.Kind == "personal" {
			key, err = vaultcrypto.Open(k.account, v.WrappedKey, vaultcrypto.AADVaultKey(v.ID))
		} else {
			key, err = vaultcrypto.OpenSealed(k.private, v.WrappedKey, vaultcrypto.AADVaultKey(v.ID))
		}
		if err == nil {
			vk[v.ID] = key
		}
	}
	var out []item
	for _, it := range d.Items {
		key := vk[it.VaultID]
		if key == nil || it.DeletedAt != nil {
			continue
		}
		plain, err := vaultcrypto.Open(key, it.Data, vaultcrypto.AADItem(it.VaultID, it.ID))
		if err != nil {
			continue
		}
		var data itemData
		if json.Unmarshal(plain, &data) != nil || data.Type == "folder" {
			continue
		}
		x := item{ID: it.ID, VaultID: it.VaultID, Data: data, Rights: rights[it.VaultID], Personal: personal[it.VaultID]}
		x.readSignIns(plain)
		out = append(out, x)
	}
	sort.Slice(out, func(i, j int) bool { return strings.ToLower(out[i].Data.Name) < strings.ToLower(out[j].Data.Name) })
	return out, nil
}

func (it item) where() string {
	if it.Data.Login != nil && len(it.Data.Login.URLs) > 0 {
		return it.Data.Login.URLs[0]
	}
	if it.Data.Connect != nil && it.Data.Connect.Host != "" {
		return it.Data.Connect.Tool + " " + it.Data.Connect.Host
	}
	return ""
}

func (it item) user() string {
	if it.From != "" {
		return "(" + it.From + ")"
	}
	if it.Data.Login != nil {
		return it.Data.Login.Username
	}
	return ""
}

// matchesMain looks where a search looked before an item could have several
// sign-ins; matches looks at all of them and at every website.
func (it item) matchesMain(q string) bool {
	return strings.Contains(strings.ToLower(it.Data.Name+"\n"+it.user()+"\n"+it.where()), strings.ToLower(q))
}

func (it item) matches(q string) bool {
	hay := []string{it.Data.Name}
	for _, s := range it.signIns() {
		hay = append(hay, s.user(), s.where())
		if s.Data.Login != nil {
			hay = append(hay, s.Data.Login.URLs...)
		}
		if s.Data.Connect != nil {
			hay = append(hay, s.Data.Connect.Host)
		}
	}
	return strings.Contains(strings.ToLower(strings.Join(hay, "\n")), strings.ToLower(q))
}

func cmdList(args []string) error {
	c, err := signedIn()
	if err != nil {
		return err
	}
	k, err := unlockKeys(c)
	if err != nil {
		return err
	}
	items, err := loadItems(c, k)
	if err != nil {
		return err
	}
	q := strings.Join(args, " ")
	for _, it := range items {
		if q != "" && !it.matches(q) {
			continue
		}
		for _, s := range it.signIns() {
			fmt.Printf("%s  %-30s  %-28s  %s\n", safe(shortID(it.ID), false), safe(it.Data.Name, false), safe(s.user(), false), safe(s.where(), false))
		}
	}
	return nil
}

// shortID is the id as the list shows it: its first 8 characters (ids come
// from the server, which could send a shorter one).
func shortID(id string) string {
	if len(id) > 8 {
		return id[:8]
	}
	return id
}

// find picks one item by id (or at least its first 8 characters, if only
// one item starts with them), exact name, or a single match. The other
// sign-ins and websites of the items count only when nothing else matches,
// so what found one item keeps finding it.
func find(items []item, q string) (item, error) {
	var exact, part, prefix []item
	for _, it := range items {
		if it.ID == q {
			return it, nil
		}
		if len(q) >= 8 && strings.HasPrefix(it.ID, q) {
			prefix = append(prefix, it)
			continue
		}
		if strings.EqualFold(it.Data.Name, q) {
			exact = append(exact, it)
		} else if it.matchesMain(q) {
			part = append(part, it)
		}
	}
	if len(prefix)+len(exact)+len(part) == 0 {
		for _, it := range items {
			if it.matches(q) {
				part = append(part, it)
			}
		}
	}
	switch {
	case len(prefix) == 1:
		return prefix[0], nil
	case len(prefix) > 1:
		// the start of an id is not enough: never pick one of them
		var ids []string
		for _, it := range prefix {
			ids = append(ids, safe(it.ID+" "+it.Data.Name, false))
		}
		return item{}, fmt.Errorf("%d items have ids starting with %q; use more of the id:\n  %s", len(prefix), q, strings.Join(ids, "\n  "))
	}
	// Members of a shared vault choose the names in it: one that is exactly
	// what somebody types does not win over an item of another vault.
	if len(exact) == 1 && (exact[0].Personal || !slices.ContainsFunc(part, func(it item) bool { return it.VaultID != exact[0].VaultID })) {
		return exact[0], nil
	}
	if len(exact) == 0 && len(part) == 1 {
		return part[0], nil
	}
	cand := append(exact, part...)
	if len(cand) == 0 {
		return item{}, fmt.Errorf("no item matches %q", q)
	}
	var names []string
	for _, it := range cand {
		names = append(names, safe(shortID(it.ID)+" "+it.Data.Name, false))
	}
	return item{}, fmt.Errorf("%d items match %q; use the id:\n  %s", len(cand), q, strings.Join(names, "\n  "))
}

func cmdGet(args []string) error {
	args, login, err := takeLogin(args)
	if err != nil {
		return err
	}
	if len(args) < 2 {
		return errors.New("usage: passzit get password|username|totp|notes|url|item NAME-OR-ID [--login USER]")
	}
	what, q := args[0], strings.Join(args[1:], " ")
	c, err := signedIn()
	if err != nil {
		return err
	}
	k, err := unlockKeys(c)
	if err != nil {
		return err
	}
	items, err := loadItems(c, k)
	if err != nil {
		return err
	}
	it, err := find(items, q)
	if err != nil {
		return err
	}
	if it, err = chooseSignIn(it, what, login); err != nil {
		return err
	}
	l := it.Data.Login
	if it.From != "" && (what == "password" || what == "username" || what == "totp") {
		return fmt.Errorf("this sign-in holds no credentials of its own (%s); get them from their own item", safe(it.From, false))
	}
	// "use" rights: fill and copy (password, user name, code, address), as
	// in the web vault; notes and the whole item are not shown
	hidden := errors.New("you may use this item, not read it: your rights in its vault are \"Connect and fill\"")
	switch what {
	case "password":
		if l == nil || l.Password == "" {
			return errors.New("this item has no password")
		}
		if hasControl(l.Password) {
			return errors.New("the password holds control characters and is not printed; copy it in the web vault")
		}
		fmt.Println(l.Password)
		if mayRead(it.Rights) {
			report(c, it.ID, "show")
		} else {
			report(c, it.ID, "copy")
		}
	case "username":
		if l == nil {
			return errors.New("this item has no user name")
		}
		if hasControl(l.Username) {
			return errors.New("the user name holds control characters and is not printed; copy it in the web vault")
		}
		fmt.Println(l.Username)
	case "totp":
		if l == nil || l.TOTP == "" {
			return errors.New("this item has no one-time code")
		}
		code, err := totpNow(l.TOTP, time.Now())
		if err != nil {
			return err
		}
		fmt.Println(code)
		report(c, it.ID, "copy")
	case "notes":
		if !mayRead(it.Rights) {
			return hidden
		}
		fmt.Println(safe(it.Data.Notes, true))
	case "url":
		fmt.Println(safe(it.where(), false))
	case "item":
		if !mayRead(it.Rights) {
			return hidden
		}
		// the whole item, with everything the vault keeps (history, settings)
		raw, err := loadRaw(c, k)
		if err != nil {
			return err
		}
		for _, r := range raw {
			if r.ID == it.ID {
				b, _ := json.MarshalIndent(r.Data, "", "  ")
				fmt.Println(safe(string(b), true))
				report(c, it.ID, "show")
			}
		}
	default:
		return fmt.Errorf("unknown field %q", what)
	}
	return nil
}

// chooseSignIn is the item as the sign-in --login names. Without it the main
// one is meant, as before an item could have several, and a hint tells about
// the others.
func chooseSignIn(it item, what, login string) (item, error) {
	all := it.signIns()
	var refs []signInRef
	for _, s := range all {
		refs = append(refs, s.ref())
	}
	if login != "" {
		i, err := pickSignIn(refs, login)
		if err != nil {
			return it, err
		}
		return all[i], nil
	}
	if len(all) > 1 && what != "notes" && what != "item" {
		fmt.Fprintf(os.Stderr, "This is the sign-in %s; others with --login: %s\n", safe(refs[0].String(), false), refList(refs[1:]))
	}
	return all[0], nil
}

// totpNow computes the current code of a base32 secret or an otpauth:// URI.
func totpNow(s string, now time.Time) (string, error) {
	// the same rules as in the web vault (totp.js): what it refuses is
	// refused here, instead of giving a wrong code
	s = strings.TrimSpace(s)
	secret, digits, period, algo := s, 6, 30, "SHA1"
	if len(s) >= 10 && strings.EqualFold(s[:10], "otpauth://") {
		u, err := url.Parse(s)
		if err != nil {
			return "", errors.New("the address of the one-time code cannot be read")
		}
		if !strings.EqualFold(u.Host, "totp") {
			return "", errors.New("only one-time codes by the time (TOTP) are supported")
		}
		q := u.Query()
		secret = q.Get("secret")
		if v := q.Get("digits"); v != "" {
			digits, _ = strconv.Atoi(v)
		}
		if v := q.Get("period"); v != "" {
			period, _ = strconv.Atoi(v)
		}
		if digits < 6 || digits > 8 || period < 10 || period > 300 {
			return "", errors.New("the one-time code has settings that are not supported (digits or period)")
		}
		if a := q.Get("algorithm"); a != "" {
			algo = strings.Replace(strings.ToUpper(a), "-", "", 1)
		}
	}
	key, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(strings.Map(func(r rune) rune {
		if r == '=' || r == '-' || unicode.IsSpace(r) {
			return -1
		}
		return unicode.ToUpper(r)
	}, secret))
	if err != nil || len(key) == 0 {
		return "", errors.New("the one-time code secret is not valid base32")
	}
	if len(key) < 10 {
		return "", errors.New("the one-time code secret is too short")
	}
	var h func() hash.Hash
	switch algo {
	case "SHA1":
		h = sha1.New
	case "SHA256":
		h = sha256.New
	case "SHA512":
		h = sha512.New
	default:
		return "", fmt.Errorf("the one-time code uses an algorithm that is not supported (%s)", safe(algo, false))
	}
	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], uint64(now.Unix()/int64(period))) // #nosec G115 -- time after 1970
	m := hmac.New(h, key)
	m.Write(msg[:])
	sum := m.Sum(nil)
	off := sum[len(sum)-1] & 0x0f
	v := binary.BigEndian.Uint32(sum[off:off+4]) & 0x7fffffff
	mod := uint32(1)
	for i := 0; i < digits; i++ {
		mod *= 10
	}
	return fmt.Sprintf("%0*d", digits, v%mod), nil
}

func cmdGenerate(args []string) error {
	fs := flag.NewFlagSet("generate", flag.ExitOnError)
	length := fs.Int("length", 20, "length of a password")
	words := fs.Int("words", 0, "a passphrase of this many words instead (EFF list, needs the server)")
	_ = fs.Parse(args)
	if *words > 0 {
		return errors.New("passphrases: use the generator of the web vault or the extension")
	}
	if *length < 8 || *length > 128 {
		return errors.New("the length must be 8 to 128")
	}
	const sets = "abcdefghijkmnopqrstuvwxyz" + "ABCDEFGHJKLMNPQRSTUVWXYZ" + "23456789" + "!#$%&*+-=?@_"
	var b strings.Builder
	for i := 0; i < *length; i++ {
		n, err := rand.Int(rand.Reader, big.NewInt(int64(len(sets))))
		if err != nil {
			return err
		}
		b.WriteByte(sets[n.Int64()])
	}
	fmt.Println(b.String())
	return nil
}
