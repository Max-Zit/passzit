package main

// passzit rotate --due works without anybody watching, in every shared vault
// the account can open. A shared vault's key is known to others, and a
// server under somebody else's control could even make a vault up: each one
// must be accepted once on this computer before the devices of its items are
// changed. The own personal vault needs no yes, since only the account key
// makes its key.

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"

	"golang.org/x/term"
)

// vaultMark names a shared vault and its key (like the browser extension
// does): a vault that comes back with another key, also after a key change,
// is asked about again.
func vaultMark(id string, key []byte) string {
	h := sha256.Sum256(key)
	return id + " " + b64.EncodeToString(h[:])
}

func (c *config) vaultAccepted(it rawItem) bool {
	return it.Personal || slices.Contains(c.VaultsOK, vaultMark(it.VaultID, it.Key))
}

// acceptVault remembers a vault. The configuration is read again first: the
// questions may have waited long, and an unlock or lock in another window
// must not be undone.
func (c *config) acceptVault(id string, key []byte) error {
	cur, err := loadConfig()
	if err != nil {
		return err
	}
	if mark := vaultMark(id, key); !slices.Contains(cur.VaultsOK, mark) {
		// the mark of its former key is of no use any more
		cur.VaultsOK = append(slices.DeleteFunc(cur.VaultsOK, func(m string) bool { return strings.HasPrefix(m, id+" ") }), mark)
		if err := cur.save(); err != nil {
			return err
		}
	}
	c.VaultsOK = cur.VaultsOK
	return nil
}

// label names a vault for the user: names repeat (and whoever made the vault
// chose it), so the id is always there.
func (v rawVault) label() string {
	if v.Name == "" {
		return safe(v.ID, false)
	}
	return fmt.Sprintf("\"%s\" (%s)", safe(v.Name, false), safe(v.ID, false))
}

func vaultLabel(vaults []rawVault, id string) string {
	for _, v := range vaults {
		if v.ID == id {
			return v.label()
		}
	}
	return safe(id, false)
}

const acceptHint = "accept it once in a terminal with: passzit rotate --accept-vaults"

// skipUnaccepted leaves out the items of vaults that were not accepted on
// this computer and prints each such vault once.
func skipUnaccepted(c *config, vaults []rawVault, items []rawItem) (ok []rawItem) {
	var order []string
	count := map[string]int{}
	for _, it := range items {
		if c.vaultAccepted(it) {
			ok = append(ok, it)
			continue
		}
		if count[it.VaultID] == 0 {
			order = append(order, it.VaultID)
		}
		count[it.VaultID]++
	}
	for _, id := range order {
		fmt.Fprintf(os.Stderr, "skipped: %d due in the shared vault %s — the vault (or its new key) was not accepted on this computer; %s\n", count[id], vaultLabel(vaults, id), acceptHint)
	}
	return ok
}

// isTerminal tells whether somebody can answer; tests replace it.
var isTerminal = func() bool { return term.IsTerminal(int(os.Stdin.Fd())) } // #nosec G115 -- a file descriptor

// yes asks a question; anything but a clear yes is a no.
func yes(question string) (bool, error) {
	a, err := prompt(question + " [y/N] ")
	if err != nil {
		return false, err
	}
	a = strings.ToLower(a)
	return a == "y" || a == "yes", nil
}

// acceptForItem asks about the vault of the one item the user named.
func acceptForItem(c *config, vaults []rawVault, it rawItem) error {
	label := vaultLabel(vaults, it.VaultID)
	if !isTerminal() {
		return fmt.Errorf("the item is in the shared vault %s, which was not accepted on this computer; %s", label, acceptHint)
	}
	ok, err := yes(fmt.Sprintf("%s is in the shared vault %s, which was not accepted on this computer yet.\nAccept the vault and change the password on %s?",
		safe(it.str("name"), false), label, safe(it.str("connect", "host"), false)))
	if err != nil {
		return err
	}
	if !ok {
		return errors.New("the vault was not accepted, so the device is not touched")
	}
	return c.acceptVault(it.VaultID, it.Key)
}

// acceptVaults lists the shared vaults and asks about each new one.
func acceptVaults() error {
	if !isTerminal() {
		return errors.New("--accept-vaults asks questions: run it in a terminal")
	}
	c, err := signedIn()
	if err != nil {
		return err
	}
	k, err := unlockKeys(c)
	if err != nil {
		return err
	}
	vaults, _, err := loadVaults(c, k)
	if err != nil {
		return err
	}
	vaults = slices.DeleteFunc(vaults, func(v rawVault) bool { return v.Personal })
	if len(vaults) == 0 {
		fmt.Fprintln(os.Stderr, "You have no shared vaults; your own vault needs no acceptance.")
		return nil
	}
	fmt.Fprintln(os.Stderr, "passzit rotate --due changes device passwords only in the shared vaults you accept here. Accept a vault only if you know it.")
	for _, v := range vaults {
		if slices.Contains(c.VaultsOK, vaultMark(v.ID, v.Key)) {
			fmt.Printf("already accepted: %s\n", v.label())
			continue
		}
		note := ""
		if slices.ContainsFunc(c.VaultsOK, func(m string) bool { return strings.HasPrefix(m, v.ID+" ") }) {
			note = " Its key was replaced since you accepted it."
		}
		ok, err := yes(fmt.Sprintf("Shared vault %s.%s Accept?", v.label(), note))
		if err != nil {
			return err
		}
		if !ok {
			fmt.Printf("not accepted: %s\n", v.label())
			continue
		}
		if err := c.acceptVault(v.ID, v.Key); err != nil {
			return err
		}
		fmt.Printf("accepted: %s\n", v.label())
	}
	return nil
}
