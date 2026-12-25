package main

// An item can hold several sign-ins (a device with a web console and SSH).
// The main one is where it always was: login, connect, rotation, history and
// passwordChanged of the item. Further ones are entries of its "logins" list
// that hold the same for themselves. The rules are those of
// internal/web/static/pz/item.js: tidySignIns, signInData, withSignIn.

import (
	"encoding/json"
	"fmt"
	"maps"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

var (
	ofLogin  = []string{"username", "password", "totp", "urls"}
	ofSignIn = []string{"connect", "rotation", "history", "passwordChanged", "passwordChangedBy"}
	signInID = regexp.MustCompile(`^[A-Za-z0-9_-]{1,40}$`)
)

// furtherSignIns are the entries of the item's list by their id, in order.
// One without a good id of its own gets it from its place in the list.
func furtherSignIns(d map[string]any) (ids []string, entries map[string]map[string]any) {
	list, ok := d["logins"].([]any)
	if !ok || d["type"] != "login" {
		return nil, nil
	}
	entries = map[string]map[string]any{}
	i := 0
	for _, x := range list {
		e, ok := x.(map[string]any)
		if !ok || e == nil {
			continue
		}
		id, _ := e["id"].(string)
		if _, seen := entries[id]; seen || !signInID.MatchString(id) {
			id = "n" + strconv.Itoa(i)
			for entries[id] != nil {
				id += "x"
			}
		}
		i++
		ids = append(ids, id)
		entries[id] = e
	}
	return ids, entries
}

// signInView is the item as if a further sign-in were its only one; nil when
// the item does not have it.
func signInView(d map[string]any, id string) map[string]any {
	_, entries := furtherSignIns(d)
	e := entries[id]
	if e == nil {
		return nil
	}
	v := maps.Clone(d)
	delete(v, "logins")
	delete(v, "passkey") // a passkey belongs to the main one
	login := map[string]any{}
	for _, k := range ofLogin {
		if x, ok := e[k]; ok {
			login[k] = x
		}
	}
	v["login"] = login
	for _, k := range ofSignIn {
		if e[k] == nil {
			delete(v, k)
		} else {
			v[k] = e[k]
		}
	}
	return v
}

// foldSignIn puts a changed view back into the item d it was made from: into
// its entry of the list, and what belongs to the whole item (its fields) to
// the item. Everything else stays as it is.
func foldSignIn(d map[string]any, id string, v map[string]any) {
	_, entries := furtherSignIns(d)
	e := entries[id]
	if e == nil {
		return
	}
	login, _ := v["login"].(map[string]any)
	maps.Copy(e, login)
	for _, k := range ofSignIn {
		if x, ok := v[k]; ok {
			e[k] = x
		}
	}
	for k, x := range v {
		if k != "login" && !slices.Contains(ofSignIn, k) {
			d[k] = x
		}
	}
}

// signIns are the sign-ins of an item, the main one first; an empty main one
// is left out when there are others.
func (r rawItem) signIns() []rawItem {
	ids, _ := furtherSignIns(r.Data)
	if len(ids) == 0 {
		return []rawItem{r}
	}
	var out []rawItem
	if r.holds() {
		out = append(out, r)
	}
	for _, id := range ids {
		x, _ := r.signIn(id)
		out = append(out, x)
	}
	if len(out) > 1 {
		for i := range out {
			out[i].Several = true
		}
	}
	return out
}

// signIn is the item seen as one of its further sign-ins.
func (r rawItem) signIn(id string) (rawItem, bool) {
	v := signInView(r.Data, id)
	if v == nil {
		return r, false
	}
	r.Sign, r.Whole, r.Data = id, r.Data, v
	return r, true
}

func (r rawItem) holds() bool {
	if r.str("login", "username") != "" || r.str("login", "password") != "" || r.str("login", "totp") != "" || r.str("connect", "tool") != "" {
		return true
	}
	if _, ok := r.Data["passkey"].(map[string]any); ok {
		return true
	}
	return len(r.urls()) > 0
}

func (r rawItem) urls() (out []string) {
	login, _ := r.Data["login"].(map[string]any)
	list, _ := login["urls"].([]any)
	for _, u := range list {
		if s, ok := u.(string); ok && s != "" {
			out = append(out, s)
		}
	}
	return out
}

// label is the name of the item for messages; with several sign-ins it says
// which one is meant.
func (r rawItem) label() string {
	name := r.str("name")
	if r.Several {
		name += " (" + r.ref().String() + ")"
	}
	return safe(name, false)
}

func (r rawItem) ref() signInRef {
	first := ""
	if u := r.urls(); len(u) > 0 {
		first = u[0]
	}
	return newRef(r.str("login", "username"), r.str("connect", "tool"), r.str("connect", "host"), first)
}

// signInRef tells the sign-ins of an item apart for --login.
type signInRef struct{ user, kind, host string }

func newRef(user, tool, host, firstURL string) signInRef {
	if tool != "" {
		return signInRef{user, tool, host}
	}
	if firstURL == "" {
		return signInRef{user, "login", ""}
	}
	if !strings.Contains(firstURL, "://") {
		firstURL = "https://" + firstURL
	}
	if u, err := url.Parse(firstURL); err == nil {
		host = u.Hostname()
	}
	return signInRef{user, "web", host}
}

func (s signInRef) String() string {
	out := s.kind + ":" + s.user
	if s.host != "" {
		out += "@" + s.host
	}
	return out
}

// is tells whether --login means this sign-in: its user name alone, or with
// the kind before it and the address after it (web:admin@10.0.0.1).
func (s signInRef) is(want string) bool {
	return slices.ContainsFunc([]string{s.user, s.kind + ":" + s.user, s.user + "@" + s.host, s.String()}, func(x string) bool { return strings.EqualFold(x, want) })
}

// pickSignIn picks the sign-in --login names.
func pickSignIn(refs []signInRef, want string) (int, error) {
	found := -1
	for i, r := range refs {
		if !r.is(want) {
			continue
		}
		if found >= 0 {
			return 0, fmt.Errorf("several sign-ins of the item match --login %q; say which one: %s", want, refList(refs))
		}
		found = i
	}
	if found < 0 {
		return 0, fmt.Errorf("the item has no sign-in %q; it has: %s", want, refList(refs))
	}
	return found, nil
}

func refList(refs []signInRef) string {
	var s []string
	for _, r := range refs {
		s = append(s, safe(r.String(), false))
	}
	return strings.Join(s, ", ")
}

// takeLogin takes "--login USER" out of the arguments, wherever it stands.
func takeLogin(args []string) (rest []string, login string, err error) {
	for i := 0; i < len(args); i++ {
		a := args[i]
		if v, ok := strings.CutPrefix(a, "--login="); ok {
			login = v
		} else if a == "--login" || a == "-login" {
			if i++; i < len(args) {
				login = args[i]
			}
		} else {
			rest = append(rest, a)
			continue
		}
		if login == "" {
			return nil, "", fmt.Errorf("--login needs a user name")
		}
	}
	return rest, login, nil
}

// readSignIns fills in the sign-ins of an item for list and get. They are
// read leniently: another program may have written any shape.
func (it *item) readSignIns(plain []byte) {
	var d map[string]any
	if json.Unmarshal(plain, &d) != nil {
		return
	}
	all := rawItem{Data: d}.signIns()
	if len(all) < 2 && all[0].Sign == "" {
		return
	}
	for _, r := range all {
		x := *it
		x.Signs = nil
		if r.Sign != "" {
			x.Data.Login = &loginData{Username: r.str("login", "username"), Password: r.str("login", "password"), URLs: r.urls(), TOTP: r.str("login", "totp")}
			x.Data.Connect = nil
			if r.str("connect", "tool") != "" {
				x.Data.Connect = &connectData{Tool: r.str("connect", "tool"), Host: r.str("connect", "host")}
			}
		}
		it.Signs = append(it.Signs, x)
	}
}

// signIns are the item once for each of its sign-ins (at least one).
func (it item) signIns() []item {
	if len(it.Signs) > 0 {
		return it.Signs
	}
	return []item{it}
}

func (it item) ref() signInRef {
	tool, host, first := "", "", ""
	if c := it.Data.Connect; c != nil {
		tool, host = c.Tool, c.Host
	}
	if l := it.Data.Login; l != nil && len(l.URLs) > 0 {
		first = l.URLs[0]
	}
	return newRef(it.user(), tool, host, first)
}
