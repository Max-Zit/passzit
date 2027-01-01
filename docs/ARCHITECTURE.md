# PassZit — architecture (0.9.x)

This document describes how PassZit 0.9.x is built. It started as the design
proposal approved by Stefan on 2026-10-29 (accounts only by invitation; 2FA
mandatory, off only on test servers; policy values changeable in the
settings) and is kept up to date with the code.

PassZit is a self-hosted password manager: a Go server with PostgreSQL, a web
vault and admin console in the browser, and browser extensions. It follows the
layout of WatchZit/RMMZit (Go server, html/template console, JSON i18n
catalogs, numbered SQL migrations, embedded PostgreSQL for development) and
BackupZit's release machinery (signed self-update, update channels, appliance
images, Linux packages). All code is written in this repository; nothing is
shared at runtime with the other products.

The one rule above all others: **a stolen server, database or backup must not
reveal any secret.** Encryption and decryption happen only on the client.

## 1. Components

| Component | What it does |
|---|---|
| `passzit-server` (Linux; Windows for development) | HTTPS console + JSON API, accounts, sign-in (auth hash, 2FA), stores only ciphertext, audit log, admin console; `passzit-server --helper` is the root side for self-update, time zone, network and restart |
| PostgreSQL | Accounts, wrapped keys, encrypted items, sessions/devices, audit log, settings |
| Web vault (served by the server, plain JavaScript modules, no framework) | Unlock, items, folders, search, generator, import/export, sharing — all crypto in the browser |
| Browser extension (Manifest V3, one code base) | Chrome, Edge, Opera, Brave, Vivaldi (Chromium package) and Firefox (Gecko package); unlock, fill, save, generator, passkeys, opening remote connections |
| MaxZit Launcher (shared with WatchZit) / `passzit-helper` | Native-messaging host of the extension: opens RDP, SSH, WinSCP, WinBox, VNC and Telnet with credentials (see 8). The console offers the MaxZit Launcher; `passzit-helper` remains for Linux |
| `passzit` command line (Linux, Windows, macOS) | Reads logins and one-time codes in scripts and changes device passwords (`passzit rotate`), decrypting on its own computer |

## 2. Cryptography (zero knowledge)

All primitives come from WebCrypto, except Argon2id.

**Argon2id in the browser:** `golang.org/x/crypto/argon2` (BSD-3, already used
by the other products) compiled by us to WebAssembly (`GOOS=js GOARCH=wasm`) —
no third-party JavaScript. Measured on 2026-10-29 in Chromium 152 on Stefan's
PC: 64 MiB / t=3 / p=4 → 0.65 s, 128 MiB → 0.98 s; the module is 2.0 MB
(0.6 MB gzip), loaded only on the unlock screen. PBKDF2-SHA256 with 600 000
iterations (0.13 s) stays as fallback only for clients without WebAssembly.

**Keys of an account**

```
master password ──Argon2id(salt, m=64 MiB, t=3, p=4)──► master key (32 B, never leaves the client)
master key ──HKDF-SHA256 "passzit/auth/v1"──► auth key  ──► sent to the server at sign-in
master key ──HKDF-SHA256 "passzit/wrap/v1"──► wrap key  ──► unwraps the account key
account key  = random 256-bit AES-GCM key, stored on the server wrapped by the wrap key
key pair     = X25519 (WebCrypto), private key wrapped by the account key, public key plain
vault key    = random 256-bit key per vault; personal vault: wrapped by the account key;
               shared vault: sealed to each member's X25519 public key (ephemeral ECDH + HKDF + AES-GCM)
item         = JSON (name, URLs, user, password, notes, TOTP secret, custom fields …)
               AES-256-GCM under the vault key, 96-bit random nonce,
               AAD = "passzit/item/v1" ‖ vault id ‖ item id  (ciphertexts cannot be swapped between items)
```

- **Everything about an item is encrypted**, including name, URLs and folder
  names. The server sees only ids, sizes, timestamps and the vault membership.
  Search and URL matching run on decrypted data in the client. Attachments and
  item documentation (a page with headings, lists, tables, code, links and
  pictures) are encrypted as files of the item.
- **Server side:** the auth key is hashed again with argon2id (server's own
  salt) before it is stored; the server never sees the master password, the
  master key or any other key in plain form.
- **Salt and KDF parameters** are per user, stored on the server and returned by
  a pre-login call. For unknown e-mail addresses the server returns a
  deterministic fake salt (HMAC of the address with a server secret) so
  addresses cannot be probed. Parameters are versioned; the client upgrades
  them at the next unlock (re-wrap the account key, no item re-encryption).
- **Changing the master password** re-wraps only the account key; existing
  sessions on other devices are ended.
- **Recovery:** without the master password the vault cannot be opened — the UI
  and the guide say so clearly. Optional **recovery key** (random, 128 bits,
  shown once as groups of letters/digits, optionally printed) wraps the account
  key a second time. **Quick unlock** (Windows Hello, Touch ID, phone screen
  lock): a platform passkey's WebAuthn PRF output, run through HKDF, seals the
  account key a third time per device; the server stores the sealed copy and
  the PRF salt only (table `unlock_keys`, web sessions only). The account key
  survives password changes, so these copies stay valid.
- **Passkeys in the vault:** the extension answers `navigator.credentials` for
  websites when the user switches it on. The relying party is checked against
  the tab's real address and the user confirms in PassZit's own window. A saved
  passkey (ECDSA P-256, "none" attestation) is an ordinary encrypted vault
  item; signing happens only in the extension.
- **Public keys of other users** (sharing) can be substituted by a malicious
  server. Mitigation: the client shows key fingerprints of members, keeps the
  confirmed fingerprints (sealed with the account key) and reports a changed
  key of a known person before anything is sealed to it.
- **Shared vaults a server makes up:** a vault key sealed to a public key does
  not prove who sealed it, so a malicious server could add a shared vault whose
  key it knows. New items never go into a vault that is not the own one by
  themselves, and the extension asks before it saves a changed password in a
  shared vault for the first time (bound to the key of that vault). A signature
  of the manager is planned.
- **Honest limit of every web vault:** the server delivers the web vault's
  JavaScript, so a fully compromised server could serve modified code. The
  extension's code comes from the store/package and cannot be changed by the
  server, so the guide recommends the extension for everyday use. The web vault
  uses a strict CSP and no third-party scripts.
- **Test vectors:** fixed vectors (KDF, HKDF, item encryption) checked in Go
  and in JavaScript, so every client produces the same bytes; an end-to-end test
  checks that a known plaintext never reaches the server.

## 3. Server security

HTTPS only; argon2id; mandatory two-factor sign-in (up to five
authenticator apps with a secret and replay guard each, WebAuthn security keys
and passkeys, recovery codes; adding or removing an app or a key needs the
master password and an existing factor; codes of an account are checked one
after the other, 50 wrong ones in 24 hours close its apps for the day); login rate limits and lockouts,
`--unblock-ip`; IP allow-list; roles; hash-chained audit log; sessions with
lifetime, idle timeout and a device list (sign out a device); CSRF via
Origin/Sec-Fetch-Site; strict CSP without inline scripts/styles;
Secure/HttpOnly/SameSite=Strict cookies; no secrets in logs; console backup
encrypted with a backup password (the vault data is ciphertext anyway): a
download, a new passphrase or another SFTP folder needs a fresh code, the last
two also a second administrator when the four-eyes rule is on.

An update that does not come up is rolled back by the root helper. It notes the
rollback in `/var/cache/passzit/rollback.json` before it takes anything away;
while the note is there `passzit-server.service` does not start (it would run on the
wrong database) and `passzit-rollback.service` goes on, at boot and every five
minutes. Dropping and restoring are one transaction (psql), rehearsed without
rows before the new version is installed. A server with users never makes a new `secret.key` by itself.

- **Extension sessions** use a bearer token (device token + short-lived access
  token) instead of cookies, listed under the user's devices and revocable.
  The extension connects with only the server address: the signed-in,
  unlocked web vault creates the device token after the user agrees and hands
  it to the extension (e-mail and master password remain as an alternative).
- **FullZit connections** (`internal/web/connect.go`, `internal/store/connect.go`):
  CONNECT v1, an OAuth 2.0 authorization code with PKCE reduced to what is
  needed. `GET /connect` shows an administrator who asks; an unknown address is
  typed, not clicked; Allow needs an authenticator code and makes a one-time
  code (2 minutes, stored as a hash); FullZit's server exchanges it at
  `POST /api/v1/connect/token` for a read token (an ordinary admin API token)
  and, when allowed, the token of a service user. Page and link pages open
  themselves once more, because the session cookie is `SameSite=Strict`.
- **Service users** read shared vaults through `/api/v1/service/` (still
  ciphertext). They have tables of their own instead of rows in `users`, so no
  query about people can take one for a person. The service token works only
  while the read token of its connection does. A manager's browser seals the
  vault key to the service's key; a key rotation must cover it like a member.
- **Lock order:** accounts → connections → groups (by id) → vaults (by id) →
  items, memberships, users; `retryTx` repeats a change PostgreSQL ended because
  of another one. `internal/store/model_test.go` runs random changes in parallel
  and checks what must always hold (longer with `PASSZIT_MODEL_SECONDS`).
- **Held keys:** when the company directory takes the last manager out of the
  group that made them one, the sealed key moves to `held_members`. It gives no
  access; the membership returns when the person is in a group of the vault
  again. A new vault key drops it.
- **Forward-only keys:** the web vault and the extension remember the newest key
  (version and hash) of each shared vault and refuse an earlier one until the
  user accepts it; the kind of a vault never changes; the extension also pins
  the account's public key. Decrypted items pass `pz/item.js` (`tidyItem`): other
  members write them, so their shape is not trusted, nor is an id in them.
- **Ownership test:** `internal/web/ownership_test.go` calls every route that
  names an object as somebody it does not belong to; a new route without a row
  there fails the test.
- **Certificates:** extensions need a certificate the browser trusts. Built-in
  ACME (Let's Encrypt, HTTP-01, or DNS-01 through Cloudflare for servers that
  are not reachable from the internet; the Cloudflare token is sealed with the
  server's secret key), an uploaded certificate, or the self-signed setup
  certificate for the first sign-in.
- **Registration:** only by invitation.
- **Sign-in:** local accounts, LDAP and SSO (OIDC, SAML). External sign-in only
  replaces the account password; the master password is still needed to
  decrypt.
  The answer of a SAML provider is a form its own page sends: `POST
  /login/sso/saml` is the one request taken from another site; it counts only
  signed, as the answer to our own request and with the signed state cookie of
  the browser.
- **A session starts only while what it comes from is still true** (the checked
  master password, the session of the web vault), decided in one transaction
  with the account locked: a password change ends every other session, also one
  that is being started.
- **Four-eyes:** an administrator action takes its values from the form alone
  (a query is refused), the held form is kept sealed, and at the approval it
  must give exactly the change that was shown. Changes of administrators take
  turns (`adminChange`): session, role and present state are read again when
  it is a request's turn, so one under way cannot undo another one. The answer
  is sent after the turn is over (`sendLater`), so a slow reader keeps nobody
  waiting; an approval whose turn does not come waits again. Settings
  that cannot be read count as strict, not as absent.
- **E-mail notifications** over SMTP (adapted from BackupZit): administrators
  get mail about the server (certificate renewal, console backups, four-eyes
  requests), users about what concerns them (invitations, emergency access,
  access requests). Messages never contain secrets.

## 4. Web vault and console

Same look as the other products: dark sidebar #0f172a, indigo #4f46e5/#818cf8,
cards, light/dark with the moon button, interface in 14 languages (en de fr es
it pt nl pl cs sr tr ru zh ja), built-in user guide in English and Serbian,
logo variant C.

- Admin and account pages (users, invites, sessions, audit, settings, update,
  backup, guide) are server-rendered html/template like WatchZit.
- Vault pages are the same layout, filled by our JavaScript from encrypted JSON;
  the i18n catalogs are shared with the JavaScript.
- **Lock:** no automatic lock by default (policy lock time 0): the vault stays
  open until the user locks it or closes the browser. The policy or the user
  can set a lock time; the last activity in any PassZit tab of the browser
  counts, on every page. Keys live only in memory (between two pages sealed
  with a key of the server session). The web vault and the
  extension share one unlock: unlocking one opens the other (the keys are
  checked against the account); a lock or sign-out in the web vault locks the
  extension, and the lock button or sign-out of the extension locks the web
  vault in all tabs of the browser (BroadcastChannel "pz-tabs"). The automatic
  lock counts for each on its own.
- Clipboard is cleared after 30 s by default (policy setting; when the browser
  allows it), also after a lock or a sign-out: the time to clear is kept for the tab,
  not the secret.
- Folders are closed at first; which ones are open is kept in this browser
  (`pz.folders:<e-mail>` in localStorage, random ids only).
- **Teams:** shared vaults with per-member and per-group rights (connect and
  fill, see passwords, add and change, manage), time-limited access, access
  requests with approval (more rights for some hours, approved by managers),
  secret links, emergency access, per-item access log, four-eyes approval,
  password history with restore.

## 5. Browser extension

- One source tree `extension/`, plain ES modules, no npm runtime dependencies;
  a Go tool (`tools/extpack`) produces the Chromium zip (Chrome, Edge, Opera,
  Brave, Vivaldi) and the Firefox zip (manifest differences, `browser.*` vs
  `chrome.*` handled by a small own shim). The crypto module is the same file
  as in the web vault.
- The extension has its own version (`extension/VERSION`), so an unchanged
  extension keeps its version across server releases. The WebAssembly
  modules in it (Argon2id, QR reader) and `wasm_exec.js` are built with
  their own fixed Go version (`WasmToolchain` in `internal/licenses`) and
  their own dependency versions (`tools/buildwasm/wasm.mod`), so a Go or
  dependency update of the server (go.mod) does not change the extension;
  both are raised together with `extension/VERSION` when a fix concerns the
  modules.
- **Permissions:** `storage`, `activeTab`, `scripting`, `alarms`,
  `clipboardWrite`, `offscreen`, `nativeMessaging`. Access to sites is an
  **optional** host permission: the PassZit server and the MaxZit consoles the
  user adds, and all sites only when the user switches on "offer to save
  logins".
- Unlocked keys live in `storage.session` (memory only, never written to
  disk), cleared on lock and browser exit. The vault is never injected into
  the page; the page receives only the one login being filled, and only in the
  top frame.
- **Fill rules:** URL match by registrable domain (eTLD+1, own copy of the
  Public Suffix List, MPL-2.0 data — compatible), with an exact-host option.
- Store publishing only when Stefan says so, with his accounts.

## 6. Data model

Numbered migrations in `internal/store/migrations`: `users` (email, name,
role, KDF params, salt, server hash of auth key, wrapped account key, public
key, wrapped private key, recovery-wrapped account key), `authenticators`
(TOTP apps of an account: name, sealed secret, last used step), `sessions`
(web and extension devices), `vaults` (personal and shared), `vault_members`
(user, vault, wrapped key, rights), `groups`, `group_members`, `vault_groups`,
`items` (id, vault, encrypted blob, revision), `folders` (encrypted name),
`attachments`, `tombstones`, `webauthn_credentials`, `unlock_keys`, `sends`
(secret links; `link_hash` proves that the link is whole before an opening
counts), `emergency_contacts`, `item_access`, `approvals` (four-eyes),
`access_requests`, `audit_log`, `settings`, `invites`, `login_blocks`,
`admin_tokens`, `connections`, `connect_codes`, `service_users`,
`service_members` (service user, vault, wrapped key), `held_members`.
Every change bumps a revision so clients sync only what changed.

## 7. What is reused from the other products

Taken from WatchZit/RMMZit (Stefan's own code, same license) and adapted:
auth (argon2id, TOTP), store/migrations, web layout/render/i18n tooling,
netacl, tlsutil, logfile, testdb, update + relsign + helper, packaging
(nfpm, systemd, install.sh), appliance image builder, CI/security workflows,
THIRD_PARTY_LICENSES tool. From BackupZit: four-eyes approval, LDAP/SSO
sign-in, console backup/restore, update channels, the SMTP sender. The MaxZit
Launcher comes from the WatchZit release.

## 8. Remote connections and WatchZit

Because the server cannot decrypt, credentials are always released by an
unlocked client.

- **Launcher:** the MaxZit Launcher (or `passzit-helper` on Linux) is the
  extension's **native-messaging host** and accepts only a paired extension
  (no `passzit://` URL handler for secrets: a URL handler can be triggered by
  any web page). It trusts nothing in a message beyond the wish: the tool must
  be known, and host, port and user pass strict character checks.
  - **RDP:** on Windows a credential for `TERMSRV/<host>` exists for a few
    seconds while `mstsc` starts; on Linux `xfreerdp` reads it from stdin. No
    password on a command line.
  - **SSH with a password:** PuTTY reads it from a file only the user can read
    (`-pwfile`, PuTTY ≥ 0.77), removed right after the start; without PuTTY,
    OpenSSH starts and the extension puts the password on the clipboard
    (cleared after the policy's time).
  - **SSH with a key:** OpenSSH reads it from a temporary file only the user
    can read, removed shortly after the start.
  - **WinBox** accepts the password only on its command line — visible to
    other processes of the same user while WinBox runs; the extension warns
    before.
  - **WinSCP, VNC viewers and Telnet** ask for the password themselves; the
    extension puts it on the clipboard.
  - Honest limit: once a password is handed to another program, PassZit cannot
    protect it inside that program.
- **WatchZit (one click):** the user adds MaxZit consoles in the extension's
  settings. When WatchZit's "Open with" is used on a device and an unlocked
  vault holds a login with the same address and tool, the extension takes the
  request and opens it through the launcher with the stored credentials.
  Locked or no match: the console opens the launcher as before.
- **Password rotation:** `passzit rotate` changes a device password over SSH
  (Linux, MikroTik, Windows) on the computer it runs on: a new password is
  made and saved in the item as a hidden field, the device is changed with the
  old one, the new one is checked with a fresh sign-in, and only then does it
  become the item's password (the old one goes into its history, the field
  away). Items opt in with a method and an interval; `passzit rotate --due`
  from cron or the Task Scheduler changes all that are due, in the own vault
  and in the shared vaults accepted once on that computer.
- **Several sign-ins in one item:** the first one is where it always was
  ("login", "connect", "history", "passwordChanged", "rotation"); further ones
  are in "logins": [{ id, username, password, totp, urls, connect, rotation,
  history, passwordChanged, passwordChangedBy }]. The web vault and the
  extension (pz/item.js) and the command line (cmd/passzit/signins.go) turn
  each into data that holds only that sign-in, so no password of one can go
  where another belongs. Programs that do not know "logins" keep it and use
  the main one; therefore a connection with credentials of its own is never
  put into the item's "connect". The vault page asks the extension for a
  further sign-in with a message of its own (pz-connect-signin), which an
  older extension ignores. A further one can also have a name ("label") and
  hold an SSH key ("ssh"). A key among several sign-ins is always in the list
  and the main one then stays empty, because older programs take only what
  they know from the main one.
- **Credentials from elsewhere** (pz/creds.js, shared by the web vault and the
  extension): instead of a password a sign-in can have a "source",
  `{ kind: "personal" }` or `{ kind: "item", vault, item, sign, name }`.
  Whoever may change a shared item writes its address and its source, so
  they could try to collect other people's passwords with a computer of their
  own. Therefore the user says yes for each item, seeing its address, and the
  yes is bound to the program, host, port, websites and source. It is kept as
  `item#sign → { from, to, link }` in a list sealed with the account key
  (`/api/account/choices`, with a revision against lost updates); the server
  cannot read it. Only a link to an item of the same vault needs no yes. Links
  do not chain; a source that is not understood asks; what is still stored
  beside a source is never used. The page only names what the user chose: the
  extension shows the credentials and the address in its own window before it
  opens a connection. The command line and the FullZit service users see where
  the credentials come from, not the credentials.

## 9. Versions

| Version | Content |
|---|---|
| 0.1–0.8 (development) | Server base, client crypto, web vault, extension, import/export, item types, TOTP, attachments, password health, packaging and appliance images, ACME, console backup, sharing, groups, LDAP/SSO, WebAuthn, secret links, emergency access, four-eyes, launcher |
| 0.9.0 | First public release (November 2026) |
| 0.9.x | WatchZit one-click opening, passkeys in the vault, quick unlock, DNS-01 certificates, e-mail notifications, `passzit` command line and `passzit rotate`, access requests, item documentation, password restore, shared unlock of web vault and extension, admin API, FullZit connections with service users, several sign-ins in one item, personal and linked credentials, several items at once |
| later | Safari, mobile apps, more import formats |

## 10. Tests and tools

Go: unit tests, go vet, staticcheck, govulncheck, gosec, race detector and
fuzzing on CI; JavaScript: own small test runner in a headless browser (Chrome
on CI), crypto vectors shared with Go; both extensions tested in real Chrome
and Firefox; Semgrep, Trivy, Gitleaks and OWASP ZAP from the lab scanner
(CT 270); a "server never sees plaintext" end-to-end test; console checked at
desktop and 375 px, light and dark. Details: [SECURITY.md](../SECURITY.md).
Lab IDs on Proxmox: 9900–9999.
