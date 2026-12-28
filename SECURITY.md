# Security policy

## Supported versions

Security fixes are released for the newest version. PassZit is before 1.0: update to each new release (the console offers it under Settings → Updates and server).

## Reporting a vulnerability

Please report security problems privately, not in a public issue:

1. Open the [Security tab](https://github.com/Max-Zit/passzit/security) of this repository.
2. Click **Report a vulnerability** and describe the problem, the affected version and how to reproduce it.

We confirm reports within a few working days, fix confirmed problems in a new release and credit the reporter in the release notes unless they prefer otherwise.

## How releases are protected

- Every release has a manifest signed with the PassZit release key (ed25519); the console's update and `install.sh` verify the signature and checksums before installing; `install.sh --version X` also refuses a signed release of another version.
- Release packages are built from tagged commits of this repository; the appliance images and the container image carry a written source offer (`SOURCE-CODE.txt`). The browser extension has its own version (`extension/VERSION`); the store packages are built from the tag of that extension version (for example `v0.9.4`), which can be older than the current server release when the extension did not change (the source archive is attached to the Firefox submission).

## Admin API boundary

The admin API (`/api/v1/`, for central consoles such as FullZit) reads counts and states only: the version, user and invitation counts, updates, the console backup and the certificate. It has no route to vault data and the server holds no key that could decrypt it. Its tokens (`pza_…`) are made by an administrator with a fresh authenticator code, stored only as a hash, expire, are bound to allowed addresses and end with their administrator's rights; every other route refuses them, and `/api/v1/` refuses sessions and extension device tokens. A test walks every route to keep it so.

### FullZit connections and service users

FullZit can be connected with one click (OAuth 2.0 authorization code with PKCE, reduced to what is needed). An address PassZit does not know is typed by the administrator, never approved by a click, because anybody can send a link with an address of their own. Allow needs a fresh authenticator code; the request on the page is sealed with the server's key; the code is single use, valid for two minutes, stored as a hash and bound to the address, the PKCE challenge, the approver and FullZit's public key. Nothing changes before the exchange.

A connection may include a **service user**: a key pair whose private key only FullZit has. It lives in tables of its own and is no user, so it cannot sign in, hold a role, join a group or own a vault. It reads only the shared vaults a manager sealed to its key in the browser, after comparing the fingerprint; the server still has no key that opens anything. Every read is logged with the purpose FullZit gave. What this cannot prevent: whoever controls that FullZit can read every login in the vaults it was given. Its access ends with the connection, and those vaults are then marked for a new key.

## How PassZit is tested

PassZit is end-to-end encrypted: the server only stores sealed data. The tests check the server, the web vault, the browser extensions and the command line separately, because a mistake in any of them could expose a vault.

**On every change** (GitHub Actions):

- build for Linux and Windows, gofmt, `go vet`, the full test suite against an embedded PostgreSQL, with the web vault's crypto, the importers and both browser extensions running in a real Chrome; the whole suite again with the Go **race detector**;
- **fuzzing** of every parser that reads untrusted input: passkey and WebAuthn data (CBOR, authenticator data, COSE keys, client data, whole registrations and sign-ins), the native messages and connection plans of the MaxZit Launcher, sealed vault data and recovery keys, sharing data, e-mail addresses, backup files on restore, network allow-lists, authenticator secrets, SSO state, SAML metadata and responses, sign-in redirects, uploaded certificates, the JSON requests of the web vault, the browser extension, the command line, sharing and access requests, the command line's authenticator codes and vault items, and QR pictures; in the browser, imported files (CSV, Bitwarden, KeePass, PassZit) are mutated thousands of times and encrypted exports damaged;
- staticcheck and gosec (Linux and Windows), govulncheck (a known vulnerability in called code fails the build unless it is listed with a reason and an end date in `.govulncheck-accepted`), Gitleaks, CodeQL, Dependabot, secret scanning with push protection and the [OpenSSF Scorecard](https://scorecard.dev/viewer/?uri=github.com/Max-Zit/passzit).

**Before every release**, in a test lab:

- source code: Semgrep, Trivy and Gitleaks;
- the running console: an authenticated OWASP ZAP scan of a freshly installed appliance, a crawl of every page as administrator and as user in English and Serbian, and probes that every administrator route refuses users and every route refuses requests without a session;
- the appliance image: Trivy over its operating-system packages, a Lynis hardening audit, testssl.sh on the console port (8443) and Nuclei; OpenVAS / Greenbone for larger releases;
- the container image `ghcr.io/max-zit/passzit`: Trivy over the built image before it is published;
- code reviews of the server's rights, the web vault's crypto and the browser extension, and the appliance images imported on Proxmox, VMware ESXi and Hyper-V.

Findings are fixed before the release; accepted risks are documented in the release notes and in the guide (Security → Honest limits).
