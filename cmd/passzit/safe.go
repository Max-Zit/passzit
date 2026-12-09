package main

import (
	"strings"
	"unicode"
)

// Item fields come from the vault, and in a shared vault anyone with
// "Add and change" rights writes them: printed raw, control characters
// (terminal escape sequences) would act on the user's terminal. safe drops
// them and the marks that turn the direction of text around; with lines,
// line breaks and tabs stay (notes), otherwise they become spaces.
func safe(s string, lines bool) string {
	s = strings.ToValidUTF8(s, "�")
	return strings.Map(func(r rune) rune {
		switch {
		case r == '\n' || r == '\t' || r == '\r':
			if lines && r != '\r' {
				return r
			}
			return ' '
		case unicode.IsControl(r), r >= 0x202A && r <= 0x202E, r >= 0x2066 && r <= 0x2069:
			return -1
		}
		return r
	}, s)
}

// hasControl tells whether a value cannot be printed as it is (a password
// or user name for a script is printed exactly or not at all).
func hasControl(s string) bool {
	return safe(s, false) != s
}

// canChange tells whether vault rights allow changing items.
func canChange(rights string) bool { return rights == "edit" || rights == "manage" }

// mayRead tells whether vault rights allow reading an item's notes, history
// and the rest: "use" rights only fill and copy, as in the web vault, which
// hides everything else from such members.
func mayRead(rights string) bool { return rights != "use" }
