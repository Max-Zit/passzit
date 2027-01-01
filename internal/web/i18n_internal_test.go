package web

import (
	"bytes"
	"encoding/json"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/max-zit/passzit/internal/extpack"
)

// uiTexts collects the English texts of the console: template {{.T "…"}}
// calls, the messages in the Go code that reach the page, and t("…") in
// the browser scripts.
func uiTexts(t *testing.T) map[string]bool {
	t.Helper()
	out := map[string]bool{}
	tmpl := regexp.MustCompile(`\.T "((?:[^"\\]|\\.)+)"`)
	files, _ := filepath.Glob("templates/*.html")
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range tmpl.FindAllStringSubmatch(string(b), -1) {
			out[unescapeText(m[1])] = true
		}
	}
	// Go: messages passed to translate/msg/T/redirect/show* and errors.
	goMsg := regexp.MustCompile(`(?:translate\([^,\n]+, |s\.msg\(r, |\.T\(|redirect\(w, r, [^\n]*?, |redirectErr\(w, r, [^,\n]+, |show\w+\(w, r, http\.Status\w+, [^"\n]*?|errors\.New\(|uiMsg\()"((?:[^"\\]|\\.)+)"`)
	for _, dir := range []string{".", "../store", "../vaultcrypto"} {
		gofiles, _ := filepath.Glob(filepath.Join(dir, "*.go"))
		for _, f := range gofiles {
			if strings.HasSuffix(f, "_test.go") {
				continue
			}
			b, _ := os.ReadFile(f)
			for _, m := range goMsg.FindAllStringSubmatch(string(b), -1) {
				if m[1] != "" {
					out[unescapeText(m[1])] = true
				}
			}
		}
	}
	for k := range out {
		if strings.HasPrefix(k, "/") {
			delete(out, k)
		}
	}
	for _, k := range jsTexts {
		out[k] = true
	}
	for c := codeWrong; c <= codeClosed; c++ {
		out[c.text()] = true
	}
	for _, k := range mailTexts(t) {
		out[k] = true
	}
	// the browser extension takes its texts from the same catalogs
	ext, err := extpack.Texts(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	for k := range ext {
		out[k] = true
	}
	for _, p := range DocPages {
		out[p.Title] = true
	}
	// Composed elsewhere.
	for _, s := range []string{"The address is already used.", "Not found.", "Weak", "Fair", "Good", "Strong", "Login", "Secure note", "Item", "Card", "Identity", "SSH key", "Cards", "Identities", "SSH keys", "Stable", "Testing (release candidates)", "1 hour", "1 day", "3 days", "7 days", "30 days",
		// kinds of a new item (vault.js KINDS)
		"Website login", "User name and password of a website", "Credentials", "User name and password without a website", "WinSCP (SFTP)", "Files on servers over SFTP", "VNC", "Screens of computers with a VNC server", "Telnet", "Older switches and devices",
		// kinds of folders (vault.js FOLDER_KINDS)
		"Folder", "Customer", "Site", "Branch office", "Department", "Data center", "Network", "Project", "Remote Desktop (RDP)", "Windows computers and servers", "SSH with a password", "Linux servers, switches and routers",
		// rights as check boxes (sharing.js), hours and states of requests (requests.js)
		"Connect and fill", "See passwords", "Add and change", "4 hours", "8 hours", "1 week",
		// requests for access (requests.go)
		"A request for access is waiting", "%s asks for access (%s) for %d hours.", "Approve or reject it in the web vault under Tools → Access requests.",
		"Your request for access was rejected", "%s rejected your request for access.", "Your request for access was approved", "%s approved your request for access (%s) for %d hours.", "The access ends by itself.",
		// FullZit connections (connect.go)
		"Connect FullZit", "FullZit connections", "This connection request is not valid. Start it again in FullZit.", "This page is too old. Start the connection again in FullZit.",
		"This is not the address the request came from. If you did not start this in your own FullZit, somebody may be trying to trick you: press Cancel.",
		"This FullZit is already connected under the address %s. Open FullZit under that address and press Connect there, or end that connection first under Settings → FullZit connections.",
		"Cancelled. FullZit got no access.", "The server had a problem. Try again.", "The connection has already ended.", "The connection has ended.",
		"Too many failed attempts. Try again later.", "The code is wrong or was already used.", "Set up two-factor sign-in with an authenticator app first.",
		"FullZit was connected", "%s connected FullZit at %s with this PassZit.", "If this was not expected, end the connection under Settings → FullZit connections.",
		"A FullZit connection was ended", "The one-time code of the connection with FullZit at %s was used twice, so somebody else may have it. The connection was ended; connect again in FullZit.",
		// e-mail (notify.go: subjects and lines of mailText, settings checks)
		"Test message", "This is a test message from PassZit. E-mail notifications work.",
		"A change waits for a second administrator", "%s asks: %s.", "It runs only after a second administrator approves it under Approvals.",
		"The console backup failed", "The backup of the PassZit console failed: %s", "The copy of the console backup failed", "The backup %s was written, but its copy failed: %s",
		"There is no recent console backup", "Daily backups of the PassZit console are on, but none has worked yet.", "The last good backup of the PassZit console is from %s.",
		// what an approval changes (approvals.go)
		"Role", "Disabled", "Full name", "People added", "People removed", "Name", "Certificate", "changed", "On", "Off", errSecretMoved,
		"Groups could not be updated", "At a sign-in of %s, the groups from the company directory could not be set. The person keeps the former groups until the next sign-in works; the server log has the reason.",
		"Authenticator app set up without single sign-on", "The administrator %s set up an authenticator app with the master password only, without %s. If this was not the administrator, reset the two-factor sign-in of the account now.",
		"PassZit holds the vault key for %s. When this person is in a group with access to those vaults again (in the company directory, or added by hand under Groups), they manage the vaults again and can make another member a manager. Do not delete the account before: without it, nobody can manage the vaults any more.",
		"Backups are still written on the server (the last one on %s), but their copy to the SFTP folder fails.",
		"Check the backup under Settings → Console backup. This notice comes once a day until a backup works.",
		"The certificate was not renewed", "PassZit could not renew the Let's Encrypt certificate of the console: %s", "The current certificate stays in use until it expires.",
		"The console certificate expires in %d days", "The certificate of %s (issued by %s) expires on %s.", "Upload a new one under Settings → Certificate.",
		"Emergency access to your vault was requested", "%s asks for emergency access to your vault.",
		"The access opens after %d days unless you reject it. Approve or reject it in the web vault under My account → Emergency access.",
		"Emergency access was approved", "%s approved your emergency access. You can open the vault now in the web vault under Emergency access.",
		"Emergency access was rejected", "%s rejected your request for emergency access.", mailEmergencyStays,
		"You are invited to PassZit", "%s invites you to the PassZit password manager of your team.",
		"Open the link below within %d days, choose your master password and set up two-factor sign-in. Only you know the master password; nobody can reset it for you.",
		"Enter the SMTP server and the sender address.", "Invalid SMTP port.", "Choose how the connection to the SMTP server is protected.", "Invalid e-mail address.",
		"Sign-in needs STARTTLS or TLS: the password must not travel unencrypted.",
		"A key pair for SSH sign-in", "WinBox (MikroTik)", "MikroTik routers and switches", "Encrypted text", "Payment card", "Name, address and contact details"} {
		out[s] = true
	}
	return out
}

func unescapeText(s string) string {
	var u string
	if err := json.Unmarshal([]byte(`"`+s+`"`), &u); err != nil {
		return s
	}
	return u
}

// TestCatalogsComplete fails when a console text has no translation in one
// of the languages. PZ_I18N_DUMP=file writes the list of texts (for
// tools/i18n).
func TestCatalogsComplete(t *testing.T) {
	texts := uiTexts(t)
	keys := make([]string, 0, len(texts))
	for k := range texts {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	if p := os.Getenv("PZ_I18N_DUMP"); p != "" {
		var b bytes.Buffer
		e := json.NewEncoder(&b)
		e.SetEscapeHTML(false)
		e.SetIndent("", " ")
		_ = e.Encode(keys)
		if err := os.WriteFile(p, b.Bytes(), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for _, l := range Languages[1:] {
		var missing []string
		for _, k := range keys {
			if catalogs[l.Code][k] == "" {
				missing = append(missing, k)
			}
		}
		if len(missing) > 0 {
			t.Errorf("%s: %d texts without translation, e.g. %q", l.Code, len(missing), missing[0])
		}
		// format verbs must match
		verbs := regexp.MustCompile(`%[sdv]`)
		for k, v := range catalogs[l.Code] {
			if strings.Join(verbs.FindAllString(k, -1), "") != strings.Join(verbs.FindAllString(v, -1), "") {
				t.Errorf("%s: format verbs differ in %q → %q", l.Code, k, v)
			}
		}
	}
}

// TestScriptLabels: the page also gets the texts the scripts keep in lists
// (kinds of folders and items, hours) and translate later.
func TestScriptLabels(t *testing.T) {
	have := map[string]bool{}
	for _, k := range jsTexts {
		if have[k] {
			t.Errorf("%q is there twice", k)
		}
		have[k] = true
	}
	for _, k := range []string{"Customer", "Site", "Branch office", "Data center", "Item", "Website login", "Screens of computers with a VNC server", "1 hour", "Connect and fill"} {
		if !have[k] {
			t.Errorf("%q is not sent to the page", k)
		}
	}
}

// mailTexts are the subjects and lines of every message in the source
// (mailText{Subject: "…", Lines: [][]any{{"…", …}}}).
func mailTexts(t *testing.T) []string {
	t.Helper()
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	text := func(e ast.Expr) {
		if l, ok := e.(*ast.BasicLit); ok && l.Kind == token.STRING {
			if s, err := strconv.Unquote(l.Value); err == nil && s != "" {
				out = append(out, s)
			}
		}
	}
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		src, err := parser.ParseFile(token.NewFileSet(), f, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		ast.Inspect(src, func(n ast.Node) bool {
			c, ok := n.(*ast.CompositeLit)
			if !ok {
				return true
			}
			if id, ok := c.Type.(*ast.Ident); !ok || id.Name != "mailText" {
				return true
			}
			for _, e := range c.Elts {
				kv, ok := e.(*ast.KeyValueExpr)
				if !ok {
					continue
				}
				if k, _ := kv.Key.(*ast.Ident); k != nil && k.Name == "Subject" {
					text(kv.Value)
				}
				if lines, ok := kv.Value.(*ast.CompositeLit); ok {
					for _, l := range lines.Elts {
						if row, ok := l.(*ast.CompositeLit); ok && len(row.Elts) > 0 {
							text(row.Elts[0])
						}
					}
				}
			}
			return true
		})
	}
	if len(out) < 20 {
		t.Fatalf("only %d texts of messages found", len(out))
	}
	return out
}
