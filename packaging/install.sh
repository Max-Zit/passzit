#!/bin/sh
# Installs the PassZit server on an existing Linux server: PostgreSQL,
# the newest signed PassZit release, a database with a random password
# and the configuration. Run as root on Debian 12+, Ubuntu 22.04+,
# AlmaLinux / Rocky Linux 9+:
#
#   curl -fsSL https://github.com/Max-Zit/passzit/releases/latest/download/install.sh | sudo sh
#
# Options (sh -s -- OPTIONS when piped):
#   --version X        install release X instead of the newest one
#   --db URL           use an existing PostgreSQL database (postgres://…)
#                      instead of installing PostgreSQL locally
#   --no-auto-updates  do not switch on automatic security updates of the OS
#   --source URL       release location (default: the official GitHub releases)
#
# Running it again on an installed server updates PassZit and keeps the
# configuration and the data.
set -eu

SOURCE=https://github.com/Max-Zit/passzit/releases
VERSION=""
DB_URL=""
AUTO_UPDATES=1
# Release signing keys (base64 Ed25519), as in internal/update.TrustedKeys.
KEYS="L9hQgf/fr4mBPgX8eiCad1YZ+SiZ7vGzUb8CFIQuNDE=" # public key, not a secret  gitleaks:allow

say() { printf '\033[1m==> %s\033[0m\n' "$*"; }
die() { printf 'error: %s\n' "$*" >&2; exit 1; }

while [ $# -gt 0 ]; do
    case "$1" in
        --version) VERSION=${2:?}; shift 2 ;;
        --db) DB_URL=${2:?}; shift 2 ;;
        --no-auto-updates) AUTO_UPDATES=0; shift ;;
        --source) SOURCE=${2:?}; shift 2 ;;
        -h|--help) sed -n '2,19p' "$0" 2>/dev/null || true; exit 0 ;;
        *) die "unknown option $1" ;;
    esac
done

[ "$(id -u)" = 0 ] || die "run as root (sudo sh)"
# An update that is still being rolled back: the server does not start while
# its note is there, and the rollback would replace what is installed now.
NOTE=/var/cache/passzit/rollback.json
if [ -e "$NOTE" ]; then
    die "a rollback of the last update is not finished; the server tries again every five minutes.
  The reason is in /var/log/passzit-helper/helper.log, for example a full disk or a stopped PostgreSQL.
  Go on with it now:   systemctl restart passzit-rollback.service
  Or give it up (the database stays as it is now; the backup from before the update is in /var/cache/passzit/backups):
    systemctl stop passzit-rollback.service; mv $NOTE $NOTE.done
  Then run this again."
fi
case "$(uname -m)" in
    x86_64) PLATFORM=linux-amd64 ;;
    aarch64|arm64) PLATFORM=linux-arm64 ;;
    *) die "the PassZit server packages are built for x86_64 (amd64) and aarch64 (arm64)" ;;
esac
[ -r /etc/os-release ] || die "unknown Linux distribution"
OS_IDS=$(. /etc/os-release; echo "${ID:-} ${ID_LIKE:-}")
OS_NAME=$(. /etc/os-release; echo "${PRETTY_NAME:-$ID}")
case " $OS_IDS " in
    *" debian "*|*" ubuntu "*) PM=apt; FORMAT=deb ;;
    *" rhel "*|*" fedora "*|*" centos "*|*" almalinux "*|*" rocky "*) PM=dnf; FORMAT=rpm ;;
    *) die "unsupported distribution $OS_NAME; use Debian, Ubuntu, AlmaLinux or Rocky Linux" ;;
esac

say "Installing required packages"
if [ $PM = apt ]; then
    export DEBIAN_FRONTEND=noninteractive
    apt-get update -q
    PKGS="curl openssl ca-certificates postgresql-client"
    [ -z "$DB_URL" ] && PKGS="$PKGS postgresql"
    [ $AUTO_UPDATES = 1 ] && PKGS="$PKGS unattended-upgrades"
    # shellcheck disable=SC2086
    apt-get install -y -q $PKGS
else
    PKGS="curl openssl ca-certificates postgresql"
    [ -z "$DB_URL" ] && PKGS="$PKGS postgresql-server"
    [ $AUTO_UPDATES = 1 ] && PKGS="$PKGS dnf-automatic"
    # shellcheck disable=SC2086
    dnf install -y -q $PKGS
fi
openssl version | grep -q '^OpenSSL [3-9]' || die "OpenSSL 3 or newer is needed to check the release signature"

WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT
case "$SOURCE" in
    https://github.com/*) if [ -n "$VERSION" ]; then BASE="$SOURCE/download/v$VERSION"; else BASE="$SOURCE/latest/download"; fi ;;
    *) BASE="$SOURCE" ;;
esac

say "Downloading the release from $BASE"
curl -fsSL -o "$WORK/manifest.json" "$BASE/manifest.json" || die "no release found at $BASE"
curl -fsSL -o "$WORK/manifest.json.sig" "$BASE/manifest.json.sig" || die "the release has no signature"

# The Ed25519 signature, checked with each trusted key (SubjectPublicKeyInfo
# prefix for Ed25519 + the raw key, in base64).
base64 -d "$WORK/manifest.json.sig" > "$WORK/sig.bin" 2>/dev/null || die "invalid release signature"
OK=0
for k in $KEYS; do
    printf -- '-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEA%s\n-----END PUBLIC KEY-----\n' "$k" > "$WORK/key.pem"
    if openssl pkeyutl -verify -pubin -inkey "$WORK/key.pem" -rawin -in "$WORK/manifest.json" -sigfile "$WORK/sig.bin" >/dev/null 2>&1; then
        OK=1
        break
    fi
done
[ $OK = 1 ] || die "the release is not signed with a PassZit release key"

# The server package of this distribution's format, with its checksum (the
# manifest has one "key": value per line).
eval "$(awk -v fmt="$FORMAT" -v plat="$PLATFORM" '
    /^  "version":/ { ver = $2; gsub(/[",]/, "", ver) }
    /^    \{/ { name = kind = format = sum = platform = "" }
    /"name":/ { name = $2; gsub(/[",]/, "", name) }
    /"kind":/ { kind = $2; gsub(/[",]/, "", kind) }
    /"format":/ { format = $2; gsub(/[",]/, "", format) }
    /"sha256":/ { sum = $2; gsub(/[",]/, "", sum) }
    /"platform":/ { platform = $2; gsub(/[",]/, "", platform) }
    /^    \}/ { if (kind == "server" && format == fmt && platform == plat) { pkg = name; pkgsum = sum } }
    END { printf "REL_VERSION=%s\nPKG=%s\nPKG_SHA=%s\n", ver, pkg, pkgsum }
' "$WORK/manifest.json")"
case "$REL_VERSION" in *[!0-9.]*|"") die "the release manifest has no valid version" ;; esac
# The signature alone does not tell which release it is: an old signed one
# could be served in place of the wanted one.
[ -z "$VERSION" ] || [ "$REL_VERSION" = "$VERSION" ] || die "the release at $BASE is $REL_VERSION, not $VERSION"
case "$PKG" in ""|*/*|*..*) die "the release has no $FORMAT server package for $PLATFORM" ;; esac
say "PassZit $REL_VERSION: $PKG"
curl -fsSL -o "$WORK/$PKG" "$BASE/$PKG" || die "download of $PKG failed"
echo "$PKG_SHA  $WORK/$PKG" | sha256sum -c - >/dev/null || die "the checksum of $PKG does not match the signed release"

FRESH=1
[ -f /etc/passzit/server.env ] && ! grep -q 'CHANGE_ME' /etc/passzit/server.env && FRESH=0

say "Installing PassZit $REL_VERSION"
chmod 644 "$WORK/$PKG"
if [ $PM = apt ]; then
    # (server.env was changed by the installation: keep it, never ask)
    apt-get -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold install -y -q "$WORK/$PKG"
else
    dnf install -y -q "$WORK/$PKG"
fi

if [ $FRESH = 1 ]; then
    ENV=/etc/passzit/server.env
    if [ -z "$DB_URL" ]; then
        say "Setting up PostgreSQL"
        if [ $PM = dnf ] && [ ! -f /var/lib/pgsql/data/PG_VERSION ]; then
            postgresql-setup --initdb
            # Password sign-in over TCP (the default is ident).
            sed -i 's/^\(host[[:space:]].*127\.0\.0\.1\/32[[:space:]]*\)ident/\1scram-sha-256/; s/^\(host[[:space:]].*::1\/128[[:space:]]*\)ident/\1scram-sha-256/' /var/lib/pgsql/data/pg_hba.conf
        fi
        systemctl enable --now postgresql
        DB_PASS=$(head -c 32 /dev/urandom | base64 | tr -dc 'A-Za-z0-9' | head -c 24)
        # The password goes to psql on its standard input (printf is built
        # into the shell): never on a command line, which every user of the
        # system can read. CREATE or ALTER is chosen first, so no failing
        # statement with the password lands in the PostgreSQL log.
        verb=CREATE
        if su postgres -s /bin/sh -c "cd /; psql -tAc \"SELECT 1 FROM pg_roles WHERE rolname = 'passzit'\"" | grep -q 1; then
            verb=ALTER
        fi
        printf "SET password_encryption = 'scram-sha-256'; %s USER passzit PASSWORD '%s';\n" "$verb" "$DB_PASS" |
            su postgres -s /bin/sh -c "cd /; psql -q -v ON_ERROR_STOP=1"
        su postgres -s /bin/sh -c "cd /; createdb -O passzit passzit" 2>/dev/null || true
        DB_URL="postgres://passzit:$DB_PASS@127.0.0.1:5432/passzit?sslmode=disable"
    fi
    tmp=$(mktemp)
    grep -v '^PASSZIT_DB=' "$ENV" > "$tmp" || true
    { cat "$tmp"; echo "PASSZIT_DB=$DB_URL"; } > "$ENV"
    rm -f "$tmp"
    chown root:passzit "$ENV"
    chmod 640 "$ENV"
fi

if [ $AUTO_UPDATES = 1 ]; then
    if [ $PM = apt ]; then
        printf 'APT::Periodic::Update-Package-Lists "1";\nAPT::Periodic::Unattended-Upgrade "1";\n' > /etc/apt/apt.conf.d/20auto-upgrades
    else
        sed -i 's/^upgrade_type.*/upgrade_type = security/; s/^apply_updates.*/apply_updates = yes/' /etc/dnf/automatic.conf 2>/dev/null || true
        systemctl enable --now dnf-automatic.timer >/dev/null 2>&1 || true
    fi
fi

# The web vault and console (8443).
if command -v firewall-cmd >/dev/null 2>&1 && firewall-cmd --state >/dev/null 2>&1; then
    firewall-cmd -q --permanent --add-port=8443/tcp && firewall-cmd -q --reload
elif command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -q 'Status: active'; then
    ufw allow 8443/tcp >/dev/null
fi

systemctl enable passzit-server >/dev/null 2>&1 || true
systemctl restart passzit-server
for i in $(seq 60); do
    curl -fsk -o /dev/null https://127.0.0.1:8443/login && break
    sleep 1
done
curl -fsk -o /dev/null https://127.0.0.1:8443/login || die "the console did not start; see: journalctl -u passzit-server"

IP=$(ip -4 route get 1.1.1.1 2>/dev/null | awk '{for (i = 1; i <= NF; i++) if ($i == "src") print $(i + 1)}')
echo
say "PassZit $REL_VERSION is running"
echo "  Web vault and console:  https://${IP:-<this server>}:8443"
# The token file is in the console user's data directory: read it as that
# user (a link there cannot make root show another file, a FIFO cannot hang
# the installer) and show it only when it looks like a token.
TOKEN=$(timeout 5 runuser -u passzit -- head -c 80 /var/lib/passzit/setup-token.txt 2>/dev/null || true)
case "$TOKEN" in "" | *[!A-Za-z0-9_-]*) TOKEN="" ;; esac
[ ${#TOKEN} -le 64 ] || TOKEN=""
if [ -n "$TOKEN" ]; then
    echo "  Setup token:  $TOKEN"
    echo "  Open it, enter the setup token and create the first administrator (with two-factor sign-in)."
fi
echo "  The browser warns about the self-signed certificate once; accept it to continue."
