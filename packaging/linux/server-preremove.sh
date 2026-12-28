#!/bin/sh
# Stop the services when the package is removed (not on an upgrade).
case "$1" in
    remove|purge|0)
        if command -v systemctl >/dev/null 2>&1; then
            systemctl disable --now passzit-helper.path >/dev/null 2>&1 || true
            systemctl disable --now passzit-rollback.service >/dev/null 2>&1 || true
            systemctl disable --now passzit-server.service >/dev/null 2>&1 || true
        fi
        # A rollback that was not finished ends here: a later installation must
        # not go on with it (the database backup it names stays).
        n=/var/cache/passzit/rollback.json
        if [ -e "$n" ]; then
            mv -f "$n" "$n.removed"
            echo "passzit: an unfinished rollback of an update was put aside ($n.removed)" >&2
        fi
        ;;
esac
