package main

import (
	"testing"

	"github.com/max-zit/passzit/internal/vaultcrypto"
)

// Only the first sign-in asks (later ones are compared with it), and only for
// something weaker than the default. Tests have no terminal: nobody is asked.
func TestAskWeakKDF(t *testing.T) {
	c := &config{}
	if c.knowsKDF("https://s", "A@x.com") {
		t.Fatal("known before the first sign-in")
	}
	if err := c.checkKDF("https://s", "a@x.com ", vaultcrypto.DefaultKDF); err != nil {
		t.Fatal(err)
	}
	if !c.knowsKDF("https://s", "A@x.com") || c.knowsKDF("https://t", "a@x.com") {
		t.Fatal("what was used is not remembered for this server and account")
	}
	weak := vaultcrypto.KDF{Alg: "argon2id", M: 19 * 1024, T: 2, P: 1}
	for _, first := range []bool{true, false} {
		if err := askWeakKDF(first, weak); err != nil {
			t.Fatal(err)
		}
	}
}
