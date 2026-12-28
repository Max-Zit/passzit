#!/bin/sh
set -e
if ! getent passwd passzit >/dev/null; then
    useradd --system --home-dir /var/lib/passzit --shell /usr/sbin/nologin passzit 2>/dev/null \
      || useradd --system --home-dir /var/lib/passzit --shell /sbin/nologin passzit
fi
install -d -m 0700 -o passzit -g passzit /var/lib/passzit
# This one lies in a directory the console user controls: made and set as
# that user, so a link put there cannot make root give another file away.
runuser -u passzit -- sh -c 'umask 027; d=/var/lib/passzit/helper
    if [ -L "$d" ] || { [ -e "$d" ] && [ ! -d "$d" ]; }; then rm -f "$d"; fi
    mkdir -p "$d" && chmod 0750 "$d"' || echo "passzit: cannot set up /var/lib/passzit/helper" >&2
install -d -m 0700 -o root -g root /var/cache/passzit
chown root:passzit /etc/passzit/server.env
chmod 640 /etc/passzit/server.env
if command -v systemctl >/dev/null 2>&1; then
    systemctl daemon-reload || true
    systemctl enable passzit-server.service >/dev/null 2>&1 || true
    systemctl enable --now passzit-helper.path >/dev/null 2>&1 || true
    systemctl enable passzit-rollback.service >/dev/null 2>&1 || true
    # An upgrade by hand (dpkg -i, rpm -U) runs the new version right away.
    systemctl try-restart passzit-server.service >/dev/null 2>&1 || true
fi
if grep -q 'CHANGE_ME' /etc/passzit/server.env; then
    echo "PassZit server installed. Set PASSZIT_DB in /etc/passzit/server.env,"
    echo "then: systemctl start passzit-server (or use install.sh, which does all of it)."
fi
# The PassZit appliance (not other servers): the setup menu on its
# screen, the start-up script and hardened SSH. It is marked by root's file
# /etc/passzit/appliance. Appliances installed before 0.9.11 have only the
# old marker in the data directory, which the console user can create on
# any server: it counts once, together with the appliance's start-up
# script, which only root can have installed.
A=/etc/passzit/appliance
root_file() { [ -f "$1" ] && [ ! -L "$1" ] && [ "$(stat -c %u "$1")" = 0 ]; }
if [ ! -e $A ] && [ -e /var/lib/passzit/.appliance ] && root_file /usr/local/sbin/passzit-appliance-boot; then
    touch $A
fi
if root_file $A; then
    a=/usr/share/passzit/appliance
    # The first start is done once the database is set (server.env is
    # root's): its marker moves out of the data directory, where the
    # console user could remove it and have the first start run again.
    if ! grep -q 'CHANGE_ME' /etc/passzit/server.env; then
        touch /etc/passzit/appliance-ready
    fi
    if [ -f /etc/systemd/system/passzit-firstboot.service ]; then
        sed -i 's#^ConditionPathExists=!/var/lib/passzit/.appliance-ready#ConditionPathExists=!/etc/passzit/appliance-ready#' /etc/systemd/system/passzit-firstboot.service
    fi
    install -m 0755 $a/passzit-setup /usr/local/sbin/passzit-setup
    install -m 0755 $a/passzit-appliance-boot /usr/local/sbin/passzit-appliance-boot
    install -m 0644 $a/passzit-appliance-boot.service /etc/systemd/system/passzit-appliance-boot.service
    install -m 0644 $a/passzit-menu.sh /etc/profile.d/passzit-menu.sh
    install -m 0440 $a/sudoers-passzit-setup /etc/sudoers.d/passzit-setup
    systemctl daemon-reload 2>/dev/null || true
    # Kernel and module hardening (Lynis), also for appliances installed
    # before; PostgreSQL settings readable only by postgres.
    install -m 0644 $a/sysctl-passzit.conf /etc/sysctl.d/60-passzit.conf
    install -m 0644 $a/modprobe-passzit.conf /etc/modprobe.d/60-passzit.conf
    sysctl -q -p /etc/sysctl.d/60-passzit.conf 2>/dev/null || true
    chmod o-rwx /etc/postgresql/*/main/*.conf 2>/dev/null || true
    systemctl enable passzit-appliance-boot.service >/dev/null 2>&1 || true
    if [ -d /etc/ssh/sshd_config.d ]; then
        install -m 0644 $a/sshd-passzit.conf /etc/ssh/sshd_config.d/50-passzit.conf
        # Inside the installer (no host keys yet) sshd -t fails anyway: take
        # the file out only when it is what makes the check fail.
        if sshd -t 2>/dev/null; then
            systemctl reload ssh 2>/dev/null || true
        else
            mv /etc/ssh/sshd_config.d/50-passzit.conf /etc/ssh/50-passzit.conf.off
            if sshd -t 2>/dev/null; then
                rm -f /etc/ssh/50-passzit.conf.off
            else
                mv /etc/ssh/50-passzit.conf.off /etc/ssh/sshd_config.d/50-passzit.conf
            fi
        fi
    fi
    [ -f /etc/passzit/appliance-ready ] && /usr/local/sbin/passzit-appliance-boot issue >/dev/null 2>&1 || true
fi
