#!/bin/sh
# Sets up the scanning box (Ubuntu 24.04 or 26.04). Run as root; safe to re-run.
#   sh setup.sh
#   AGENT_PUBKEY='ssh-ed25519 AAAA… agent' sh setup.sh   # also installs the agent login's key
set -eu

[ "$(id -u)" -eq 0 ] || { echo "run as root" >&2; exit 1; }
export DEBIAN_FRONTEND=noninteractive

timedatectl set-timezone UTC
apt-get update
apt-get -y full-upgrade
apt-get -y install docker.io cron unattended-upgrades curl rsync
systemctl enable --now docker cron

# Security updates install daily at 21:00 UTC; the box reboots at 22:00, only when one needs it.
# No scan may run in that window (CONTRACT.md, "The box"; tests/cron.sh checks the schedule).
cat > /etc/apt/apt.conf.d/52scan-box << 'CONF'
APT::Periodic::Update-Package-Lists "1";
APT::Periodic::Unattended-Upgrade "1";
Unattended-Upgrade::Automatic-Reboot "true";
Unattended-Upgrade::Automatic-Reboot-Time "22:00";
CONF
mkdir -p /etc/systemd/system/apt-daily-upgrade.timer.d
cat > /etc/systemd/system/apt-daily-upgrade.timer.d/scan-box.conf << 'CONF'
[Timer]
OnCalendar=
OnCalendar=*-*-* 21:00
RandomizedDelaySec=15m
CONF
systemctl daemon-reload
systemctl restart apt-daily-upgrade.timer

# SSH: keys only, no agent forwarding. sshd -t stops here before a bad file reaches sshd.
cat > /etc/ssh/sshd_config.d/10-scan-box.conf << 'CONF'
PasswordAuthentication no
KbdInteractiveAuthentication no
AllowAgentForwarding no
CONF
sshd -t
systemctl try-reload-or-restart ssh.service

# The agent login: whoever runs the box day to day (a person, or an ops agent). It's an admin, like
# root: the box holds no production credentials, which is the boundary (README, "Trust").
id agent > /dev/null 2>&1 || useradd -m -s /bin/bash agent
usermod -aG sudo,docker agent
echo 'agent ALL=(ALL) NOPASSWD:ALL' > /etc/sudoers.d/agent
chmod 0440 /etc/sudoers.d/agent
visudo -cqf /etc/sudoers.d/agent
if [ -n "${AGENT_PUBKEY:-}" ]; then
    install -d -m 0700 -o agent -g agent /home/agent/.ssh
    printf '%s\n' "$AGENT_PUBKEY" > /home/agent/.ssh/authorized_keys
    chown agent:agent /home/agent/.ssh/authorized_keys
    chmod 0600 /home/agent/.ssh/authorized_keys
fi

# Folders: scripts (copied from the repo by ./deploy), reports (readable by every login),
# credentials (root only).
install -d -m 0755 /opt/security-scans /srv/security-scans /srv/security-scans/reports
install -d -m 0700 /etc/security-scans
[ -e /srv/security-scans/reports/runs.log ] || install -m 0644 /dev/null /srv/security-scans/reports/runs.log
# Trials (run-scan trial-<name>): try-outs before a job's PR. The agent owns the folder.
install -d -m 0755 -o agent -g agent /srv/security-scans/trials

echo "setup done"
[ ! -e /var/run/reboot-required ] || echo "a reboot is needed: reboot"
