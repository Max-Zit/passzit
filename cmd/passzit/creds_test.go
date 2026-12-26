package main

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

// Sign-ins with a key, a name, or credentials from elsewhere: nothing that is
// still stored beside a source is given out or changed on a device.
func TestCredentialsFromElsewhere(t *testing.T) {
	const plain = `{"type":"login","name":"Portal","login":{"username":"","password":"","urls":[]},"logins":[
		{"id":"k","username":"root","password":"","ssh":{"privateKey":"KEY","publicKey":"PUB"},"connect":{"tool":"ssh","host":"10.0.0.1"},"rotation":{"method":"linux","days":1}},
		{"id":"c","label":"Console","username":"root","password":"Console-1"},
		{"id":"p","username":"old","password":"Stored-1","source":{"kind":"personal"},"connect":{"tool":"ssh","host":"10.0.0.1"},"rotation":{"method":"linux","days":1}},
		{"id":"l","username":"","password":"","source":{"kind":"item","item":"x","name":"Domain admin"},"connect":{"tool":"rdp","host":"10.0.0.1"}},
		{"id":"o","username":"odd","password":"Stored-2","source":"what"}]}`
	var it item
	if err := json.Unmarshal([]byte(plain), &it.Data); err != nil {
		t.Fatal(err)
	}
	it.readSignIns([]byte(plain))
	var got []string
	for _, s := range it.signIns() {
		got = append(got, s.Sign+"="+s.user())
	}
	if s := strings.Join(got, " "); s != "k=root c=root p=(personal credentials) l=(Domain admin) o=(personal credentials)" {
		t.Errorf("sign-ins: %s", s)
	}
	var d map[string]any
	_ = json.Unmarshal([]byte(plain), &d)
	for _, r := range (rawItem{Data: d}).signIns() {
		if r.due(time.Now()) {
			t.Errorf("%s: its password would be changed on the device", r.Sign)
		}
	}
	// a single sign-in, too
	var one item
	const single = `{"type":"login","name":"One","login":{"username":"u","password":"Stored-3"},"source":{"kind":"personal"},"connect":{"tool":"rdp","host":"h"}}`
	_ = json.Unmarshal([]byte(single), &one.Data)
	one.readSignIns([]byte(single))
	if one.From == "" || one.user() == "u" {
		t.Errorf("one: %+v", one)
	}
}
