#!/bin/sh
# Runs inside the newly installed system (preseed late_command).
set -e
cd /root/passzit-install
# The appliance marker first: the package then installs the setup menu and
# the start-up script of the appliance. It is root's file in /etc/passzit,
# not in the data directory the console user can write to.
mkdir -p /etc/passzit
touch /etc/passzit/appliance
dpkg -i passzit-server_*.deb
install -m 0755 passzit-firstboot /usr/local/sbin/passzit-firstboot
install -m 0644 passzit-firstboot.service /etc/systemd/system/passzit-firstboot.service
systemctl enable passzit-firstboot.service
# The first start sets the database password and switches the server on; until
# then it would only start with a wrong one and start again.
systemctl disable passzit-server.service
# Automatic security updates of Debian.
printf 'APT::Periodic::Update-Package-Lists "1";\nAPT::Periodic::Unattended-Upgrade "1";\n' > /etc/apt/apt.conf.d/20auto-upgrades
# Where to get the source code of the GPL software, and the exact Debian
# packages of this installation.
mkdir -p /usr/share/doc/passzit
install -m 0644 SOURCE-CODE.txt /usr/share/doc/passzit/SOURCE-CODE.txt
dpkg-query -W -f '${Package} ${Version}\n' > /usr/share/doc/passzit/debian-packages.txt
# The administrator chooses its own password at the first sign-in. The
# installer's fixed password is locked here; the first start gives the
# account a random first password shown only on the console screen
# (passzit-appliance-boot first-password), so nobody on the network can
# sign in over SSH before the owner. pzadmin stays in the sudo group: root
# has no password, so sudo with the owner's own password is the way to
# maintain the appliance; the menu itself needs no password (sudoers).
chage -d 0 pzadmin
usermod -L pzadmin
usermod -aG sudo pzadmin
# systemd-networkd with DHCP on whatever adapter the machine has, and DNS
# from the lease (systemd-resolved): the same on a server and in every copy
# of a VM image. Settings → Network changes it later.
mkdir -p /etc/systemd/network
printf '# Written by PassZit (Settings -> Network).\n[Match]\nName=en* eth*\n\n[Network]\nDHCP=ipv4\n' > /etc/systemd/network/50-passzit.network
printf 'auto lo\niface lo inet loopback\n' > /etc/network/interfaces
systemctl enable systemd-networkd systemd-networkd-wait-online systemd-resolved
ln -sf /run/systemd/resolve/stub-resolv.conf /etc/resolv.conf
# No name announcements on the network (LLMNR, mDNS): only ports 22 and 8443
# stay open.
mkdir -p /etc/systemd/resolved.conf.d
printf '[Resolve]\nLLMNR=no\nMulticastDNS=no\n' > /etc/systemd/resolved.conf.d/50-passzit.conf
if [ -f IMAGE ]; then
    # A VM image is copied many times: no host identity baked in (SSH keys
    # and the machine ID are created at the first start).
    rm -f /etc/ssh/ssh_host_*
    truncate -s 0 /etc/machine-id
    rm -f /var/lib/dbus/machine-id
    apt-get clean
fi
