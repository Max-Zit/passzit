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
	"net"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

var (
	ofLogin  = []string{"username", "password", "totp", "urls"}
	ofSignIn = []string{"label", "connect", "ssh", "source", "rotation", "history", "passwordChanged", "passwordChangedBy"}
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
	return viewOf(d, entries[id])
}

func viewOf(d, e map[string]any) map[string]any {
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

// maxSignIns is how many sign-ins of an item the commands work with: far more
// than the web vault puts into one. The rest stays in the item.
const maxSignIns = 100

// signIns are the sign-ins of an item, the main one first; an empty main one
// is left out when there are others.
func (r rawItem) signIns() []rawItem {
	ids, entries := furtherSignIns(r.Data)
	if len(ids) == 0 {
		return []rawItem{r}
	}
	var out []rawItem
	if r.holds() {
		out = append(out, r)
	}
	for _, id := range ids[:min(len(ids), maxSignIns)] {
		x := r
		x.Sign, x.Whole, x.Data = id, r.Data, viewOf(r.Data, entries[id])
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

// deviceAccount is what a sign-in is for. It tells whether a sign-in read
// again is the one that was chosen: the main one has no id, and a list
// without ids has only places.
type deviceAccount struct{ user, tool, host, port string }

func (r rawItem) account() deviceAccount {
	return deviceAccount{r.str("login", "username"), r.str("connect", "tool"), strings.ToLower(r.str("connect", "host")), r.str("connect", "port")}
}

// sameAccount gives the item's other sign-ins for the account whose password
// just changed the new one too: a device merged from an SSH and a WinSCP
// item has it twice. That is the same address, user name and old password; a
// port forwarded to another device must not match, so another SSH port, or
// any other port than the usual one, is left alone.
func sameAccount(d map[string]any, changed device, set func(holder, login map[string]any)) {
	host, port, err := net.SplitHostPort(changed.addr)
	if err != nil {
		return
	}
	is := func(holder, login map[string]any) {
		at := rawItem{Data: map[string]any{"connect": holder["connect"], "login": login}}
		a := at.account()
		if a.tool == "" || a.user != changed.user || !strings.EqualFold(a.host, host) || at.str("login", "password") != changed.old {
			return
		}
		usual := map[string]string{"ssh": "22", "winscp": "22", "rdp": "3389", "vnc": "5900", "telnet": "23", "winbox": "8291"}[a.tool]
		if a.port == "" || a.port == "0" {
			a.port = usual
		}
		if usual == "22" && a.port == port || usual != "22" && port == "22" && a.port == usual {
			set(holder, login)
		}
	}
	if login, ok := d["login"].(map[string]any); ok {
		is(d, login)
	}
	_, entries := furtherSignIns(d)
	for _, e := range entries {
		is(e, e)
	}
}

func (r rawItem) holds() bool {
	if r.str("login", "username") != "" || r.str("login", "password") != "" || r.str("login", "totp") != "" || r.str("connect", "tool") != "" {
		return true
	}
	if _, ok := r.Data["passkey"].(map[string]any); ok {
		return true
	}
	return len(r.urls()) > 0 || r.Data["source"] != nil || r.hasKey()
}

// hasKey: it signs in with an SSH key.
func (r rawItem) hasKey() bool {
	return r.str("ssh", "privateKey") != "" || r.str("ssh", "publicKey") != ""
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
	return newRef(r.Sign, r.str("login", "username"), r.str("connect", "tool"), r.str("connect", "host"), r.str("connect", "port"), first)
}

// signInRef tells the sign-ins of an item apart for --login.
type signInRef struct{ id, user, kind, host, port string }

func newRef(id, user, tool, host, port, firstURL string) signInRef {
	if tool != "" {
		if port == "0" {
			port = ""
		}
		return signInRef{id, user, tool, host, port}
	}
	if firstURL == "" {
		return signInRef{id, user, "login", "", ""}
	}
	port = ""
	if !strings.Contains(firstURL, "://") {
		firstURL = "https://" + firstURL
	}
	if u, err := url.Parse(firstURL); err == nil {
		host, port = u.Hostname(), u.Port()
	}
	return signInRef{id, user, "web", host, port}
}

// at is the address, with the port when the item names one.
func (s signInRef) at() string {
	if s.port == "" {
		return s.host
	}
	return net.JoinHostPort(s.host, s.port)
}

func (s signInRef) String() string {
	out := s.kind + ":" + s.user
	if s.host != "" {
		out += "@" + s.at()
	}
	return out
}

// is tells whether --login means this sign-in: its user name alone, or with
// the kind before it and the address after it (web:admin@10.0.0.1:8443), or
// its id. An id somebody chose like a user name makes both match, so it
// never stands in for that user.
func (s signInRef) is(want string) bool {
	names := []string{s.user, s.kind + ":" + s.user}
	for _, at := range []string{s.host, s.at()} {
		names = append(names, s.user+"@"+at, s.kind+":"+s.user+"@"+at)
	}
	return s.id != "" && s.id == want || slices.ContainsFunc(names, func(x string) bool { return strings.EqualFold(x, want) })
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

// refList names the sign-ins; those that look the same also by their id.
func refList(refs []signInRef) string {
	count := map[string]int{}
	for _, r := range refs {
		count[strings.ToLower(r.String())]++
	}
	var s []string
	for _, r := range refs {
		n := r.String()
		if count[strings.ToLower(n)] > 1 && r.id != "" {
			n += " (" + r.id + ")"
		}
		s = append(s, safe(n, false))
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
	if d["type"] == "login" {
		it.From = sourceName(d)
	}
	all := rawItem{Data: d}.signIns()
	if len(all) < 2 && all[0].Sign == "" {
		return
	}
	for _, r := range all {
		x := *it
		x.Signs, x.Sign = nil, r.Sign
		if r.Sign != "" {
			x.Data.Login = &loginData{Username: r.str("login", "username"), Password: r.str("login", "password"), URLs: r.urls(), TOTP: r.str("login", "totp")}
			x.Data.Connect = nil
			if r.str("connect", "tool") != "" {
				x.Data.Connect = &connectData{Tool: r.str("connect", "tool"), Host: r.str("connect", "host")}
				x.Data.Connect.Port, _ = strconv.Atoi(r.str("connect", "port"))
			}
			x.From = sourceName(r.Data)
		}
		it.Signs = append(it.Signs, x)
	}
}

// sourceName says where the credentials of a sign-in are when it holds none:
// each user takes their own, or those of another item ("source", creds.js).
func sourceName(d map[string]any) string {
	s, ok := d["source"].(map[string]any)
	if d["source"] == nil {
		return ""
	}
	if ok && s["kind"] == "item" {
		if n, _ := s["name"].(string); n != "" {
			return n
		}
		return "credentials of another item"
	}
	return "personal credentials"
}

// signIns are the item once for each of its sign-ins (at least one).
func (it item) signIns() []item {
	if len(it.Signs) > 0 {
		return it.Signs
	}
	return []item{it}
}

func (it item) ref() signInRef {
	tool, host, port, first := "", "", "", ""
	if c := it.Data.Connect; c != nil {
		tool, host, port = c.Tool, c.Host, strconv.Itoa(c.Port)
	}
	if l := it.Data.Login; l != nil && len(l.URLs) > 0 {
		first = l.URLs[0]
	}
	return newRef(it.Sign, it.user(), tool, host, port, first)
}
