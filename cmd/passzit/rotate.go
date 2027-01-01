package main

// passzit rotate changes the password of a device login on the device itself
// (over SSH) and then saves it in the vault — on this computer, so the server
// never sees a password. Items opt in under "Change the password on the
// device" in the web vault (method and interval); passzit rotate --due,
// started daily by cron or the Task Scheduler, changes all that are due.
//
// Order of work: a new password is made and saved in the item as a hidden
// field, so it is never lost; the device is changed with the old one; the
// new one is checked with a fresh sign-in; and only then it becomes the
// item's password (the old one goes into its history) and the field is
// removed.

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf16"

	"golang.org/x/crypto/ssh"

	"github.com/max-zit/passzit/internal/vaultcrypto"
)

// rotation is the item's "Change the password on the device" setting.
type rotation struct {
	Method string `json:"method"` // linux, mikrotik, windows
	Days   int    `json:"days"`
	Last   string `json:"last,omitempty"`
}

// rawItem keeps everything of an item, so a rewrite loses nothing.
type rawItem struct {
	ID, VaultID string
	Revision    int64
	Key         []byte
	Rights      string // the user's rights in the vault
	KeyVersion  int    // the vault key Key is
	Personal    bool   // in the own personal vault
	Data        map[string]any
	// Of an item with several sign-ins (signins.go): Sign is the id of a
	// further one, Data the item as if that were its only one, and Whole
	// the item itself. The main sign-in has no id, and Data is the item.
	Sign    string
	Whole   map[string]any
	Several bool
}

func (r rawItem) str(path ...string) string {
	var cur any = r.Data
	for _, p := range path {
		m, ok := cur.(map[string]any)
		if !ok {
			return ""
		}
		cur = m[p]
	}
	switch v := cur.(type) {
	case string:
		return v
	case float64:
		return strconv.Itoa(int(v))
	}
	return ""
}

func (r rawItem) rotation() *rotation {
	m, ok := r.Data["rotation"].(map[string]any)
	// no password of its own to change: it belongs to another item, or the
	// sign-in is with a key
	if !ok || r.Data["source"] != nil || r.hasKey() {
		return nil
	}
	b, _ := json.Marshal(m)
	var rt rotation
	if json.Unmarshal(b, &rt) != nil || rt.Method == "" {
		return nil
	}
	if rt.Days <= 0 {
		rt.Days = 90
	}
	return &rt
}

// due tells whether the password should change now.
func (r rawItem) due(now time.Time) bool {
	rt := r.rotation()
	if rt == nil {
		return false
	}
	last := rt.Last
	if last == "" {
		last = r.str("passwordChanged")
	}
	t, err := time.Parse(time.RFC3339, last)
	return err != nil || now.Sub(t) >= time.Duration(rt.Days)*24*time.Hour
}

// rawVault is a vault this account can open.
type rawVault struct {
	ID         string
	Key        []byte
	Personal   bool // the own vault: only the account key makes its key
	Rights     string
	KeyVersion int
	Name       string // empty when it does not open
}

func loadRaw(c *config, k *keys) ([]rawItem, error) {
	_, items, err := loadVaults(c, k)
	return items, err
}

// loadVaults reads the vaults that open and their items.
func loadVaults(c *config, k *keys) ([]rawVault, []rawItem, error) {
	var d struct {
		Vaults []struct {
			ID         string `json:"id"`
			Kind       string `json:"kind"`
			WrappedKey string `json:"wrapped_key"`
			Rights     string `json:"rights"`
			KeyVersion int    `json:"key_version"`
			Data       string `json:"data"` // the sealed name
		} `json:"vaults"`
		Items []struct {
			ID        string     `json:"id"`
			VaultID   string     `json:"vault_id"`
			Revision  int64      `json:"revision"`
			DeletedAt *time.Time `json:"deleted_at"`
			Data      string     `json:"data"`
		} `json:"items"`
	}
	if err := call(c.Server, c.Token, "GET", "/api/sync", nil, &d); err != nil {
		return nil, nil, err
	}
	var vaults []rawVault
	byID := map[string]rawVault{}
	for _, v := range d.Vaults {
		rv := rawVault{ID: v.ID, Personal: v.Kind == "personal", Rights: v.Rights, KeyVersion: v.KeyVersion}
		var err error
		if rv.Personal {
			rv.Key, err = vaultcrypto.Open(k.account, v.WrappedKey, vaultcrypto.AADVaultKey(v.ID))
		} else {
			rv.Key, err = vaultcrypto.OpenSealed(k.private, v.WrappedKey, vaultcrypto.AADVaultKey(v.ID))
		}
		if err != nil {
			continue
		}
		if name, err := vaultcrypto.Open(rv.Key, v.Data, vaultcrypto.AADVaultName(v.ID)); err == nil {
			rv.Name = string(name)
		}
		vaults = append(vaults, rv)
		byID[v.ID] = rv
	}
	var out []rawItem
	for _, it := range d.Items {
		v, ok := byID[it.VaultID]
		if !ok || it.DeletedAt != nil {
			continue
		}
		plain, err := vaultcrypto.Open(v.Key, it.Data, vaultcrypto.AADItem(it.VaultID, it.ID))
		if err != nil {
			continue
		}
		var m map[string]any
		if json.Unmarshal(plain, &m) != nil {
			continue
		}
		out = append(out, rawItem{ID: it.ID, VaultID: it.VaultID, Revision: it.Revision, Key: v.Key, Rights: v.Rights, KeyVersion: v.KeyVersion, Personal: v.Personal, Data: m})
	}
	return vaults, out, nil
}

// newDevicePassword avoids characters that shells and RouterOS quote.
func newDevicePassword(n int) (string, error) {
	const set = "abcdefghijkmnopqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789-_.%+=@"
	var b strings.Builder
	for i := 0; i < n; i++ {
		x, err := rand.Int(rand.Reader, big.NewInt(int64(len(set))))
		if err != nil {
			return "", err
		}
		b.WriteByte(set[x.Int64()])
	}
	return b.String(), nil
}

func cmdRotate(args []string) error {
	args, login, err := takeLogin(args)
	if err != nil {
		return err
	}
	fs := flag.NewFlagSet("rotate", flag.ExitOnError)
	dueOnly := fs.Bool("due", false, "change every password that is due")
	dry := fs.Bool("dry-run", false, "only show what would change")
	length := fs.Int("length", 24, "length of the new passwords")
	accept := fs.Bool("accept-vaults", false, "choose the shared vaults whose devices may be changed from this computer")
	_ = fs.Parse(args)
	if *length < 12 || *length > 64 {
		return errors.New("the length must be 12 to 64")
	}
	if *accept {
		if *dueOnly || *dry || login != "" || fs.NArg() > 0 {
			return errors.New("--accept-vaults is used alone")
		}
		return acceptVaults()
	}
	if *dueOnly && login != "" {
		return errors.New("--login names a sign-in of one item; --due changes all that are due")
	}
	if !*dueOnly && fs.NArg() == 0 {
		return errors.New("usage: passzit rotate NAME-OR-ID [--login USER] | passzit rotate --due [--dry-run] | passzit rotate --accept-vaults")
	}
	c, err := signedIn()
	if err != nil {
		return err
	}
	k, err := unlockKeys(c)
	if err != nil {
		return err
	}
	vaults, all, err := loadVaults(c, k)
	if err != nil {
		return err
	}
	var todo []rawItem
	now := time.Now()
	if *dueOnly {
		for _, it := range all {
			for _, s := range it.signIns() {
				if s.due(now) {
					todo = append(todo, s)
				}
			}
		}
	} else {
		q := strings.Join(fs.Args(), " ")
		var cands []rawItem
		for _, it := range all {
			if it.ID == q || (len(q) >= 8 && strings.HasPrefix(it.ID, q)) || strings.EqualFold(it.str("name"), q) {
				cands = append(cands, it)
			}
		}
		if len(cands) != 1 {
			return fmt.Errorf("%d items match %q; use the id (passzit list)", len(cands), q)
		}
		one, err := rotatingSignIn(cands[0], login)
		if err != nil {
			return err
		}
		cands[0] = one
		if !canChange(cands[0].Rights) {
			return errors.New(noRightsText)
		}
		if !*dry && !c.vaultAccepted(cands[0]) {
			if err := acceptForItem(c, vaults, cands[0]); err != nil {
				return err
			}
		}
		todo = cands
	}
	todo, skipped := changeable(todo)
	for _, it := range skipped {
		fmt.Fprintf(os.Stderr, "skipped: %s — %s\n", it.label(), noRightsText)
	}
	unknown := 0
	if *dueOnly {
		n := len(todo)
		todo = skipUnaccepted(c, vaults, todo)
		unknown = n - len(todo)
	}
	failed := 0
	for _, it := range todo {
		name := it.label()
		if *dry {
			fmt.Printf("would change: %s (%s %s)\n", name, safe(it.rotation().Method, false), safe(it.str("connect", "host"), false))
			continue
		}
		// as it is now: somebody may have changed it since the list was read
		it, err := latestSignIn(c, k, it)
		if err == nil && *dueOnly && !it.due(now) {
			fmt.Printf("already changed: %s\n", name)
			continue
		}
		if err == nil && !c.vaultAccepted(it) {
			// the server sent another key (or vault) than a moment ago
			err = errors.New("its vault has a new key that was not accepted on this computer, so the device is not touched; " + acceptHint)
		}
		if err == nil {
			err = rotateOne(c, k, it, *length)
		}
		if err != nil {
			failed++
			fmt.Fprintln(os.Stderr, failLine(name, err))
			continue
		}
		fmt.Printf("changed: %s\n", name)
	}
	if failed > 0 {
		return fmt.Errorf("%d of %d passwords were not changed", failed, len(todo))
	}
	if len(todo) == 0 && len(skipped) == 0 && unknown == 0 {
		fmt.Fprintln(os.Stderr, "Nothing is due.")
	}
	return nil
}

// rotatingSignIn is the sign-in of an item whose password is changed: the one
// --login names, else the only one with the setting.
func rotatingSignIn(it rawItem, login string) (rawItem, error) {
	var found []rawItem
	var refs, all []signInRef
	signs := it.signIns()
	for _, s := range signs {
		all = append(all, s.ref())
		if s.rotation() != nil {
			found = append(found, s)
			refs = append(refs, s.ref())
		}
	}
	noSetting := errors.New("this item has no \"Change the password on the device\" setting (web vault, Remote connection)")
	if login != "" {
		// among those with the setting first: the web console may have the
		// same user name
		if i, err := pickSignIn(refs, login); err == nil {
			return found[i], nil
		} else if len(found) > 0 && slices.ContainsFunc(refs, func(r signInRef) bool { return r.is(login) }) {
			return it, err
		}
		if _, err := pickSignIn(all, login); err != nil {
			return it, err
		}
		return it, noSetting
	}
	switch len(found) {
	case 0:
		return it, noSetting
	case 1:
		return found[0], nil
	}
	return it, fmt.Errorf("the item has %d sign-ins whose password can be changed; say which one with --login: %s", len(found), refList(refs))
}

// failLine is the message of a failed change. The error carries what the
// device answered and the host name from the item (anyone who may edit a
// shared item writes it): control characters and escapes are taken out
// before they reach the terminal.
func failLine(name string, err error) string {
	return name + ": " + safe(err.Error(), false)
}

// noRightsText explains a skipped item: the device is not touched, since the
// new password could not be saved (others would be locked out of it).
const noRightsText = "you may not change items of its vault (your rights do not include \"Add and change\"), so the device is not touched"

// changeable splits items into those the user may save after changing the
// device and those that must not be touched.
func changeable(items []rawItem) (ok, skipped []rawItem) {
	for _, it := range items {
		if canChange(it.Rights) {
			ok = append(ok, it)
		} else {
			skipped = append(skipped, it)
		}
	}
	return ok, skipped
}

var errItemGone = errors.New("the item is no longer in the vault")

// latestItem reads one item again, with the current key of its vault.
func latestItem(c *config, k *keys, id string) (rawItem, error) {
	all, err := loadRaw(c, k)
	if err != nil {
		return rawItem{}, err
	}
	for _, it := range all {
		if it.ID == id {
			return it, nil
		}
	}
	return rawItem{}, errItemGone
}

var errSignInGone = errors.New("the item does not have this sign-in any more (another user name, address or place in the list)")

// latestSignIn reads an item again, as the same sign-in: with the same id and
// for the same account, since without ids only the place in the list tells
// them apart, and the main one can be exchanged with another. When it is gone
// the item comes with the error.
func latestSignIn(c *config, k *keys, it rawItem) (rawItem, error) {
	now, err := latestItem(c, k, it.ID)
	if err != nil {
		return now, err
	}
	s := now
	if it.Sign != "" {
		var ok bool
		if s, ok = now.signIn(it.Sign); !ok {
			return now, errSignInGone
		}
	}
	if s.account() != it.account() {
		return now, errSignInGone
	}
	s.Several = it.Several
	return s, nil
}

// saveWaits are the pauses before a save is tried again when the server
// cannot be reached or fails (a restart, an update): under two minutes in
// all. Tests shorten them.
var saveWaits = []time.Duration{2 * time.Second, 5 * time.Second, 10 * time.Second, 20 * time.Second, 30 * time.Second, 40 * time.Second}

// transient tells whether a request may work when it is sent again: the
// server was not reached, its answer was cut off, or it failed (5xx).
func transient(err error) bool {
	var ae *apiError
	if errors.As(err, &ae) {
		return ae.Status >= 500
	}
	var ue *url.Error
	var se *json.SyntaxError
	return errors.As(err, &ue) || errors.As(err, &se)
}

// change is one change to an item.
type change struct {
	old   string                      // the password the item must still have
	apply func(d map[string]any)      // makes the change
	done  func(d map[string]any) bool // whether the item has it already
	whole func(d map[string]any)      // after apply: a change to the item with all its sign-ins, if any
}

// saveChange applies a change to an item, saves it and returns the item as
// it is then. When the item or the key of its vault changed meanwhile, the
// change is applied again to what is there now, unless somebody else set
// another password. waits are the pauses before new tries after a transient
// failure (none: no new try).
func saveChange(c *config, k *keys, it rawItem, ch change, waits []time.Duration) (rawItem, error) {
	conflicts, stale := 0, false
	for {
		var err error
		if stale {
			var now rawItem
			if now, err = latestSignIn(c, k, it); err == nil {
				if ch.done(now.Data) {
					return now, nil // a save whose answer was lost
				}
				if now.str("login", "password") != ch.old {
					return it, errors.New("somebody saved another password in the item meanwhile")
				}
				// another key than the one agreed to: whoever made it could
				// read what is saved with it
				if !c.vaultAccepted(now) {
					return it, errors.New("its shared vault got another key meanwhile, which was not accepted on this computer")
				}
				it, stale = now, false
			} else {
				err = fmt.Errorf("the item changed meanwhile; reading it again: %w", err)
			}
		}
		if err == nil {
			var next rawItem
			if next, err = saveOnce(c, it, ch); err == nil {
				return next, nil
			}
			var ae *apiError
			if errors.As(err, &ae) && ae.Status == http.StatusConflict && k != nil && conflicts < 3 {
				conflicts++
				stale = true
				continue
			}
		}
		if !transient(err) || len(waits) == 0 {
			return it, err
		}
		time.Sleep(waits[0])
		waits = waits[1:]
	}
}

// saveOnce applies a change to a copy of the item, so a second try does not
// apply it twice, and saves that. A change to a further sign-in goes back
// into the whole item, whose other sign-ins stay as they are.
func saveOnce(c *config, it rawItem, ch change) (rawItem, error) {
	whole := it.Data
	if it.Sign != "" {
		whole = it.Whole
	}
	b, err := json.Marshal(whole)
	if err != nil {
		return it, err
	}
	var d map[string]any
	if err := json.Unmarshal(b, &d); err != nil {
		return it, err
	}
	if it.Sign == "" {
		ch.apply(d)
	} else {
		v := signInView(d, it.Sign)
		if v == nil {
			return it, errSignInGone
		}
		ch.apply(v)
		foldSignIn(d, it.Sign, v)
	}
	if ch.whole != nil {
		ch.whole(d)
	}
	plain, err := json.Marshal(d)
	if err != nil {
		return it, err
	}
	sealed, err := vaultcrypto.Seal(it.Key, plain, vaultcrypto.AADItem(it.VaultID, it.ID))
	if err != nil {
		return it, err
	}
	rev, err := saveItem(c, it, sealed)
	if err != nil {
		return it, err
	}
	it.Data, it.Revision = d, rev
	if it.Sign != "" {
		it.Whole, it.Data = d, signInView(d, it.Sign)
	}
	return it, nil
}

// device is where and how an item's password is changed.
type device struct {
	method, addr, user, old string
}

func (r rawItem) device() (device, error) {
	rt := r.rotation()
	host, user, old := r.str("connect", "host"), r.str("login", "username"), r.str("login", "password")
	if rt == nil || host == "" || user == "" || old == "" {
		return device{}, errors.New("the item needs an address, a user name and the current password")
	}
	port := 22
	if t := r.str("connect", "tool"); t == "ssh" || t == "winscp" {
		if p, _ := strconv.Atoi(r.str("connect", "port")); p > 0 {
			port = p
		}
	}
	return device{rt.Method, net.JoinHostPort(host, strconv.Itoa(port)), user, old}, nil
}

func rotateOne(c *config, k *keys, it rawItem, length int) error {
	if !canChange(it.Rights) {
		return errors.New(noRightsText)
	}
	dev, err := it.device()
	if err != nil {
		return err
	}
	nw, err := newDevicePassword(length)
	if err != nil {
		return err
	}
	// first into the item: whatever happens from here on, the password the
	// device may get is not only in the memory of this command
	it, err = keepUnconfirmed(c, k, it, dev.old, nw)
	if err != nil {
		return fmt.Errorf("the new password could not be saved in the item first (%w), so the device was not touched", err)
	}
	// the save may have found a newer item
	if dev, err = it.device(); err != nil {
		return dropUnconfirmed(c, k, it, nw, err)
	}
	cause := changeOnDevice(dev.method, dev.addr, dev.user, dev.old, nw)
	var untouched *notStartedError
	if errors.As(cause, &untouched) { // no sign-in, so nothing was changed
		return dropUnconfirmed(c, k, it, nw, cause)
	}
	// Only a sign-in tells what the device has now. An error does not mean
	// that nothing changed (the connection may have ended after the device
	// took the password), and no error does not mean that it did (RouterOS
	// refuses with a text and no error status).
	if err := sshCheck(dev.addr, dev.user, nw); err != nil {
		if cause == nil {
			cause = fmt.Errorf("signing in with the new password failed: %w", err)
		}
		if sshCheck(dev.addr, dev.user, dev.old) == nil {
			return dropUnconfirmed(c, k, it, nw, fmt.Errorf("the device did not take the new password, the old one still works: %w", cause))
		}
		return fmt.Errorf("%w; the device answers to neither password now. It may have the new one: that is saved in the item as the hidden field %q", cause, unconfirmedField)
	}
	return confirm(c, k, it, dev, nw)
}

// confirm makes the new password, which the device has now, the item's
// password: the old one goes into the history and the extra field away, in
// one save, together with the item's other sign-ins for the same account.
func confirm(c *config, k *keys, it rawItem, dev device, nw string) error {
	old := dev.old
	now := time.Now().UTC().Format(time.RFC3339)
	keep := 10
	var acct account
	if call(c.Server, c.Token, "GET", "/api/account", nil, &acct) == nil && acct.HistoryCount > 0 {
		keep = acct.HistoryCount
	}
	set := func(d, login map[string]any) {
		login["password"] = nw
		hist, _ := d["history"].([]any)
		hist = append(hist, map[string]any{"password": old, "changed": now, "by": c.Email})
		if len(hist) > keep {
			hist = hist[len(hist)-keep:]
		}
		d["history"] = hist
		d["passwordChanged"] = now
		d["passwordChangedBy"] = c.Email
		if rm, ok := d["rotation"].(map[string]any); ok {
			rm["last"] = now
		}
	}
	_, err := saveChange(c, k, it, change{old: old, apply: func(d map[string]any) {
		login, _ := d["login"].(map[string]any)
		set(d, login) // there is one: its password was read before
		removeUnconfirmed(d, nw)
	}, whole: func(d map[string]any) { sameAccount(d, dev, set) }, done: func(d map[string]any) bool {
		return rawItem{Data: d}.str("login", "password") == nw
	}}, saveWaits)
	if err != nil {
		if k != nil {
			// somebody may have removed the field or the item meanwhile: then
			// this is the only copy
			cur, lerr := latestSignIn(c, k, it)
			if errors.Is(lerr, errItemGone) || ((lerr == nil || errors.Is(lerr, errSignInGone)) && !hasUnconfirmed(cur.Data, nw)) {
				return fmt.Errorf("the device has the NEW password %q, but saving it failed (%w) and the item does not hold it any more: write it down and save it in the web vault", nw, err)
			}
		}
		return fmt.Errorf("the device has the NEW password, but making it the item's password failed (%w): it is in the item's hidden field %q; move it to the password in the web vault", err, unconfirmedField)
	}
	report(c, it.ID, "rotated")
	return nil
}

// unconfirmedField is the item field that holds a new password until it is
// known that the device took it (its name goes on with the time).
const unconfirmedField = "New password (not confirmed)"

// keepUnconfirmed saves a new password the device may get as a hidden field
// of the item; the item's password stays. A field left by an earlier
// attempt keeps its place in the list, so no password that may be the right
// one is lost.
func keepUnconfirmed(c *config, k *keys, it rawItem, old, nw string) (rawItem, error) {
	name := unconfirmedField + " "
	if it.Sign != "" { // the field is the item's: say whose password it is
		name += it.ref().String() + " "
	}
	name += time.Now().UTC().Format("2006-01-02 15:04 UTC")
	return saveChange(c, k, it, change{old: old, apply: func(d map[string]any) {
		fields, _ := d["fields"].([]any)
		d["fields"] = append(fields, map[string]any{"name": name, "value": nw, "hidden": true})
	}, done: func(d map[string]any) bool { return hasUnconfirmed(d, nw) }}, nil)
}

// dropUnconfirmed removes the field again when the device keeps the old
// password, and returns the cause.
func dropUnconfirmed(c *config, k *keys, it rawItem, nw string, cause error) error {
	_, err := saveChange(c, k, it, change{old: it.str("login", "password"),
		apply: func(d map[string]any) { removeUnconfirmed(d, nw) },
		done:  func(d map[string]any) bool { return !hasUnconfirmed(d, nw) }}, saveWaits)
	if err != nil {
		return fmt.Errorf("%w; the hidden field %q could not be removed from the item (%v): the device does not have that password", cause, unconfirmedField, err)
	}
	return cause
}

// isUnconfirmed tells whether a field holds this new password. Fields of
// earlier attempts hold others and stay.
func isUnconfirmed(field any, nw string) bool {
	f, _ := field.(map[string]any)
	name, _ := f["name"].(string)
	return strings.HasPrefix(name, unconfirmedField) && f["value"] == nw
}

func hasUnconfirmed(d map[string]any, nw string) bool {
	fields, _ := d["fields"].([]any)
	return slices.ContainsFunc(fields, func(f any) bool { return isUnconfirmed(f, nw) })
}

func removeUnconfirmed(d map[string]any, nw string) {
	if fields, ok := d["fields"].([]any); ok {
		d["fields"] = slices.DeleteFunc(fields, func(f any) bool { return isUnconfirmed(f, nw) })
	}
}

// saveItem saves the item, naming the vault key it is sealed with, and
// returns its new revision. Servers before 0.9.11 do not know key_version
// and refuse the request ("bad_request") although nothing else is wrong; the
// save is repeated without it then (those servers do not check the key
// anyway). A newer server answers a stale key with 409, never this.
func saveItem(c *config, it rawItem, sealed string) (int64, error) {
	body := map[string]any{"vault_id": it.VaultID, "data": sealed, "revision": it.Revision, "key_version": it.KeyVersion}
	var res struct {
		Revision int64 `json:"revision"`
	}
	err := call(c.Server, c.Token, "PUT", "/api/items/"+it.ID, body, &res)
	var ae *apiError
	if errors.As(err, &ae) && ae.Status == http.StatusBadRequest && ae.Code == "bad_request" {
		delete(body, "key_version")
		err = call(c.Server, c.Token, "PUT", "/api/items/"+it.ID, body, &res)
	}
	return res.Revision, err
}

// ---- SSH

func knownHostsPath() (string, error) {
	p, err := configPath()
	if err != nil {
		return "", err
	}
	return filepath.Join(filepath.Dir(p), "known_hosts.json"), nil
}

var knownMu sync.Mutex

// hostKeyCheck trusts a device's key the first time (and remembers it);
// a different key later stops the change.
func hostKeyCheck(hostname string, _ net.Addr, key ssh.PublicKey) error {
	knownMu.Lock()
	defer knownMu.Unlock()
	p, err := knownHostsPath()
	if err != nil {
		return err
	}
	k := base64.StdEncoding.EncodeToString(key.Marshal())
	if _, ok, err := knownKey(p, hostname, k, key); ok || err != nil {
		return err
	}
	// a new device: read once more under the lock, another command may
	// have added something
	unlock, err := lockFile(p + ".lock")
	if err != nil {
		return err
	}
	defer unlock()
	known, ok, err := knownKey(p, hostname, k, key)
	if ok || err != nil {
		return err
	}
	known[hostname] = k
	b, _ := json.MarshalIndent(known, "", "  ")
	return replaceFile(p, b)
}

// knownKey reads the list and reports whether it holds this key of the
// device; another key of it is an error.
func knownKey(p, hostname, k string, key ssh.PublicKey) (map[string]string, bool, error) {
	// Without the list every key would count as new, also a changed one.
	known := map[string]string{}
	b, err := os.ReadFile(p) // #nosec G304 -- the user's own config file
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, false, fmt.Errorf("the list of known SSH keys cannot be read: %w", err)
	}
	if err == nil {
		if err := json.Unmarshal(b, &known); err != nil || known == nil {
			return nil, false, fmt.Errorf("the list of known SSH keys (%s) is damaged; repair it, or remove it when you can check the keys of your devices again", p)
		}
	}
	prev, ok := known[hostname]
	if ok && prev != k {
		return nil, false, fmt.Errorf("the SSH key of %s changed (%s) — if that is expected, remove it from %s", hostname, ssh.FingerprintSHA256(key), p)
	}
	return known, ok, nil
}

// lockFile keeps another passzit command from changing the same file
// meanwhile (it would drop what this one adds). It is held for moments: one
// older than five seconds was left by a command that was stopped.
func lockFile(p string) (func(), error) {
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		return nil, err
	}
	for end := time.Now().Add(10 * time.Second); ; time.Sleep(50 * time.Millisecond) {
		f, err := os.OpenFile(p, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600) // #nosec G304 -- beside the user's own config file
		if err == nil {
			_ = f.Close()
			return func() { _ = os.Remove(p) }, nil
		}
		if st, serr := os.Stat(p); serr == nil && time.Since(st.ModTime()) > 5*time.Second {
			_ = os.Remove(p)
			continue
		}
		if time.Now().After(end) {
			return nil, fmt.Errorf("the key of this device cannot be remembered (no right to write, or another passzit command is at it): %w", err)
		}
	}
}

// replaceFile writes a file next to its place and then moves it there: a
// crash leaves the old or the new content, never half of one.
func replaceFile(path string, b []byte) error {
	if real, err := filepath.EvalSymlinks(path); err == nil {
		path = real // a link to another folder stays one
	}
	f, err := os.CreateTemp(filepath.Dir(path), filepath.Base(path)+".*") // (made with mode 0600)
	if err != nil {
		return err
	}
	_, err = f.Write(b)
	if serr := f.Sync(); err == nil {
		err = serr
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(f.Name(), path)
	}
	if err != nil {
		_ = os.Remove(f.Name())
	}
	return err
}

func sshConfig(user, password string) *ssh.ClientConfig {
	return &ssh.ClientConfig{
		User: user,
		Auth: []ssh.AuthMethod{ssh.Password(password), ssh.KeyboardInteractive(func(_, _ string, qs []string, _ []bool) ([]string, error) {
			a := make([]string, len(qs))
			for i := range a {
				a[i] = password
			}
			return a, nil
		})},
		HostKeyCallback: hostKeyCheck,
		Timeout:         20 * time.Second,
	}
}

func sshCheck(addr, user, password string) error {
	cl, err := sshDial(addr, user, password)
	if err != nil {
		return err
	}
	return cl.Close()
}

// deviceTime is how long one connection to a device may last in all: a
// device that stops answering must not hold up the command (and the only
// copy of a new password) for ever. Tests shorten it.
var deviceTime = 90 * time.Second

// sshDial signs in to a device; the connection ends after deviceTime.
func sshDial(addr, user, password string) (*ssh.Client, error) {
	cfg := sshConfig(user, password)
	conn, err := net.DialTimeout("tcp", addr, 20*time.Second)
	if err != nil {
		return nil, err
	}
	_ = conn.SetDeadline(time.Now().Add(deviceTime))
	c, chans, reqs, err := ssh.NewClientConn(conn, addr, cfg)
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	return ssh.NewClient(c, chans, reqs), nil
}

// notStartedError is a failure before anything was sent to the device.
type notStartedError struct{ error }

func (e *notStartedError) Unwrap() error { return e.error }

func changeOnDevice(method, addr, user, old, nw string) error {
	cl, err := sshDial(addr, user, old)
	if err != nil {
		return &notStartedError{fmt.Errorf("SSH sign-in with the current password: %w", err)}
	}
	defer cl.Close()
	s, err := cl.NewSession()
	if err != nil {
		return err
	}
	defer s.Close()
	// stdout and stderr are copied by two goroutines of the session: one
	// buffer behind one lock
	out := &lockedBuffer{b: new(bytes.Buffer), mu: new(sync.Mutex)}
	s.Stdout, s.Stderr = out, out
	switch method {
	case "mikrotik":
		q := func(v string) string {
			return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`, `$`, `\$`).Replace(v) + `"`
		}
		err = s.Run("/password old-password=" + q(old) + " new-password=" + q(nw) + " confirm-new-password=" + q(nw))
		if err == nil && strings.TrimSpace(out.String()) != "" {
			// it says nothing when it worked, and refuses with a text and no
			// error status ("failure: …", "not enough permissions (9)")
			err = errors.New("RouterOS answered")
		}
	case "windows":
		s.Stdin = strings.NewReader(windowsValues(user, old, nw))
		err = s.Run("powershell -NoProfile -NonInteractive -EncodedCommand " + utf16Base64(windowsRead+windowsChange))
	case "linux":
		err = passwdOverPTY(s, out, old, nw)
	default:
		return &notStartedError{fmt.Errorf("unknown method %q", method)}
	}
	if err != nil {
		msg := strings.TrimSpace(out.String())
		if len(msg) > 300 {
			msg = msg[len(msg)-300:]
		}
		return fmt.Errorf("the device refused the change: %v %s", err, msg)
	}
	return nil
}

// The PowerShell script of the windows method. It holds no value: Windows
// writes command lines (4688) and script texts (4104) into the event log
// when auditing is on, and a password there would be readable for whoever
// reads the log. The values come over standard input (windowsValues), as
// base64: no quotes, no code page and no line end can change them.
const (
	windowsRead = "$ErrorActionPreference='Stop'; " +
		"$u,$o,$n=@([Console]::In.ReadLine().Split(' ') | ForEach-Object { [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($_)) }); "
	windowsChange = "([adsi]('WinNT://./' + $u + ',user')).ChangePassword($o, $n)"
)

// windowsValues is the line windowsRead reads.
func windowsValues(user, old, nw string) string {
	b := func(v string) string { return base64.StdEncoding.EncodeToString([]byte(v)) }
	return b(user) + " " + b(old) + " " + b(nw) + "\n"
}

func utf16Base64(s string) string {
	u := utf16.Encode([]rune(s))
	b := make([]byte, 2*len(u))
	for i, v := range u {
		binary.LittleEndian.PutUint16(b[2*i:], v)
	}
	return base64.StdEncoding.EncodeToString(b)
}

// passwdOverPTY answers the prompts of passwd: the current password first
// (when asked), then the new one twice.
func passwdOverPTY(s *ssh.Session, buf *lockedBuffer, old, nw string) error {
	if err := s.RequestPty("xterm", 24, 80, ssh.TerminalModes{ssh.ECHO: 0}); err != nil {
		return err
	}
	in, err := s.StdinPipe()
	if err != nil {
		return err
	}
	if err := s.Start("LC_ALL=C passwd"); err != nil {
		return err
	}
	done := make(chan error, 1)
	go func() { done <- s.Wait() }()
	answered, news := 0, 0
	deadline := time.Now().Add(30 * time.Second)
	for time.Now().Before(deadline) {
		select {
		case err := <-done:
			if news < 2 {
				return fmt.Errorf("passwd ended early: %v", err)
			}
			return err
		case <-time.After(150 * time.Millisecond):
		}
		text := strings.ToLower(buf.String())
		prompts := strings.Count(text, "password:")
		if prompts <= answered {
			continue
		}
		last := text[strings.LastIndex(text[:strings.LastIndex(text, "password:")+1], "\n")+1:]
		if strings.Contains(last, "current") || strings.Contains(last, "old") || strings.Contains(last, "(current)") {
			_, _ = in.Write([]byte(old + "\n"))
		} else {
			_, _ = in.Write([]byte(nw + "\n"))
			news++
		}
		answered = prompts
	}
	return errors.New("passwd did not finish in time")
}

type lockedBuffer struct {
	b  *bytes.Buffer
	mu *sync.Mutex
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}
