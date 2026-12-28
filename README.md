<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="brand/passzit-logo-on-dark.svg">
    <img src="brand/passzit-logo-on-light.svg" alt="PassZit" height="64">
  </picture>
</p>

# PassZit

[![Latest release](https://img.shields.io/github/v/release/Max-Zit/passzit?label=release)](https://github.com/Max-Zit/passzit/releases/latest)
[![License: AGPL v3](https://img.shields.io/badge/license-AGPLv3-blue)](LICENSE)
[![CI](https://github.com/Max-Zit/passzit/actions/workflows/ci.yml/badge.svg)](https://github.com/Max-Zit/passzit/actions/workflows/ci.yml)
[![Security scan](https://github.com/Max-Zit/passzit/actions/workflows/security.yml/badge.svg)](https://github.com/Max-Zit/passzit/actions/workflows/security.yml)
[![OpenSSF Best Practices](https://www.bestpractices.dev/projects/18235/badge)](https://www.bestpractices.dev/projects/18235)

**Free, open-source, self-hosted password manager** for people and teams — your own server, end-to-end encrypted vaults, and browser extensions for Chrome, Edge, Firefox, Opera, Brave and Vivaldi.

> **Status:** under active development; the first public release was 0.9.0 in November 2026 and new versions come out often. Development happens on the `develop` branch; follow the repository or [Discussions](https://github.com/Max-Zit/passzit/discussions) for news.

**Browser extension:** [Chrome Web Store](https://chromewebstore.google.com/detail/kldmhdpnijihjfgfgngfjooppfhidcfc) (also Brave, Opera, Vivaldi) · [Firefox Add-ons](https://addons.mozilla.org/firefox/addon/passzit/) · [Microsoft Edge Add-ons](https://microsoftedge.microsoft.com/addons/detail/lnncodjlllmeaoebmnncjaofiaiipghe) · or download it from your PassZit console (*Extensions*).

| | |
|---|---|
| [![The PassZit extension fills the login of the current site](packaging/stores/images/store-1.png)](packaging/stores/images/store-1.png) | [![All vaults in the extension: websites, RDP, SSH, WinBox](packaging/stores/images/store-2.png)](packaging/stores/images/store-2.png) |
| Fills the login and 2FA code only on the site it belongs to | Websites, remote connections and more from your own server |

## Installation

| Way | Best for |
|---|---|
| **VM image** (OVA for VMware/VirtualBox, QCOW2 for Proxmox/KVM, VHDX for Hyper-V) | import, start, sign in — Debian, PostgreSQL and PassZit ready |
| **Appliance ISO** | a new VM or a physical server |
| **Install script** | an existing Debian 12+, Ubuntu 22.04+, AlmaLinux / Rocky Linux 9+ server |
| **Packages** (deb, rpm; amd64, arm64) | your own PostgreSQL and configuration |
| **Container image** (`ghcr.io/max-zit/passzit`, Docker Compose with PostgreSQL) | Docker hosts and NAS systems |
| **TrueNAS SCALE app** (community catalog) | TrueNAS SCALE systems |

```sh
curl -fsSL https://github.com/Max-Zit/passzit/releases/latest/download/install.sh | sudo sh
```

The script checks the release signature, installs PostgreSQL, starts the service and prints the address and the setup token. Open `https://SERVER:8443`, enter the token and create the first administrator. Images and packages: [latest release](https://github.com/Max-Zit/passzit/releases/latest). Requirements: 2 vCPU, 2 GB RAM, 16 GB disk.

### Docker

```sh
curl -fsSLO https://raw.githubusercontent.com/Max-Zit/passzit/main/packaging/docker/docker-compose.yml
curl -fsSL -o .env https://raw.githubusercontent.com/Max-Zit/passzit/main/packaging/docker/.env.example
# set DB_PASSWORD in .env, then:
docker compose up -d
docker compose exec passzit passzit-server -setup-token
```

Open `https://HOST:8443`, enter the token and create the first administrator. The image is built from the signed server package of each release, runs as an unprivileged user without a shell and keeps its data (secret key, certificates) in the `data` volume next to the database. Update with `docker compose pull && docker compose up -d`; the console shows when a new version is out. Back up with *Settings → Console backup*.

### TrueNAS SCALE

PassZit is in the TrueNAS community app catalog: *Apps → Discover Apps*, search for **PassZit** and install it. Set a database password; the app brings its own PostgreSQL 18 and keeps the data and the database in the app's storage. The console listens on port **30647** (changeable under *Network* of the app). Get the setup token in the shell of the `passzit` container (*Apps → PassZit → Shell*): `passzit-server -setup-token`, then open `https://<TrueNAS address>:30647`. Updates come through TrueNAS (*Apps → Update*); the `docker compose` commands the console shows apply only to Docker.


## Features

- **End-to-end encryption, zero knowledge:** the browser derives keys from the master password with Argon2id (64 MiB, 3 passes), encrypts every item — name, user name, password, websites, notes, files — with AES-256-GCM and sends only ciphertext. The server stores an argon2id hash of a separate auth key and never sees the master password or any key it could use. Details: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).
- **Web vault:** websites, remote connections (RDP, SSH, WinSCP, WinBox, VNC, Telnet), several sign-ins in one item (SSH key, console password and web console of one server), personal credentials for shared devices and one entry for many devices, several items changed or deleted at once, clean-up after an import, SSH keys (Ed25519 generated in the browser), secure notes, cards, identities; one-time codes (TOTP, copied with one click; the key is typed, read from a QR code or pasted as a screenshot, and shown as a QR code for another phone), encrypted file attachments, own fields, nested folders typed as customer, site, branch, department, data center, network or project, favourites, moving items and folders between folders and vaults by dragging, search across all vaults, trash, password history with restore, documentation per item (an encrypted page with headings, tables, code and pictures), password health report with an optional breach check (k-anonymity), clipboard clearing; installable as an app.
- **Passkeys in the vault:** the extension saves website passkeys as encrypted vault items and signs in with them in every browser it runs in.
- **Unlock:** one unlock for the web vault and the browser extension; no automatic lock by default (the policy or the user can set one); unlock with **Windows Hello**, Touch ID or the phone's screen lock through a passkey (WebAuthn PRF — the server keeps only the sealed key).
- **Browser extensions** for Chrome, Edge, Opera, Brave, Vivaldi and Firefox, from the stores or the console; connected by entering the server address: fill logins only on the matching site (Public Suffix List), enter the one-time code by itself on the next step (once, can be switched off), a shortcut that fills the best login, offer to save new and changed logins, fill cards and addresses into payment and shipping forms, scan a 2FA QR code, generator, search.
- **Remote connections:** double-click an RDP, SSH, WinSCP, WinBox, VNC or Telnet item and the paired **MaxZit Launcher** (shared with [WatchZit](https://github.com/Max-Zit/watchzit), downloadable from the console) opens it with the stored credentials — also in one click from a device in WatchZit (*Open with*); its websites open from the same row.
- **Teams:** shared vaults with per-user rights (view, use, edit, manage), groups, time-limited access, access requests with approval (more rights for some hours), LDAP and SSO (OIDC, SAML) sign-in, secret links, emergency access, per-item access log, four-eyes approval that shows every change (also for adding people to groups and for the secrets of the console backup).
- **Command line:** the `passzit` command (Linux, Windows, macOS) reads logins and one-time codes in scripts, and `passzit rotate` changes device passwords over SSH (Linux, MikroTik, Windows) and saves the new ones; it decrypts on its own computer.
- **Import and export:** Chrome, Edge, Firefox, Safari, Bitwarden, KeePass/KeePassXC, 1Password, LastPass and generic CSV; encrypted PassZit export.
- **Accounts:** only by invitation; mandatory two-factor sign-in (several authenticator apps, security keys and passkeys, recovery codes); recovery key for a forgotten master password; master-password change without re-encrypting the items.
- **Administration:** roles, vault policy (lock time, clipboard, key derivation, minimum length, trash, file limits, breach check), sessions and sign-in blocks, IP allow-list and trusted reverse proxies, hash-chained audit log, e-mail notifications; a read-only **admin API** (`/api/v1/`, tokens `pza_…` with expiry and allowed addresses) for central consoles such as FullZit that returns counts and states only and never touches vault data; **FullZit connected with one click**, which a vault's manager can give shared vaults to read (end-to-end encrypted, every read logged); interface in 14 languages; user guide in English and Serbian.
- **Operation:** one-line installer with signature check, deb/rpm packages, appliance images, certificates from Let's Encrypt (HTTP-01 or Cloudflare DNS-01) or uploaded, signed self-update with rollback and Stable/Testing channels, encrypted daily console backups with SFTP copy and restore.

## Planned

- Safari and mobile apps.
- More import formats.

## Building

```sh
go run ./tools/buildwasm                          # Argon2id WebAssembly module for the browser
go build -o passzit-server ./cmd/passzit-server
./passzit-server --dev-embedded-db --data-dir ./data --listen 127.0.0.1:8443
```

Open `https://127.0.0.1:8443`, enter the setup token from `./data/setup-token.txt` and create the first administrator. Tests: `go test ./...` (the browser-crypto test runs when Chrome or Edge is installed).

PassZit is made by [MaxZit](https://maxzit.com), like [BackupZit](https://github.com/Max-Zit/backupzit), [RMMZit](https://github.com/Max-Zit/rmmzit) and [WatchZit](https://github.com/Max-Zit/watchzit).

## License

GNU Affero General Public License v3.0 only (AGPL-3.0-only) — see [LICENSE](LICENSE). Third-party components: [THIRD_PARTY_LICENSES.md](THIRD_PARTY_LICENSES.md). Paid support will be offered by MaxZit.
