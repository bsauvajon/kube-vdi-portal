#!/bin/bash
set -euxo pipefail
export DEBIAN_FRONTEND=noninteractive

# Pin datasource to skip Azure/EC2/GCE/etc network probes on cloud-init-network.service,
# which otherwise stack their timeouts and delay boot by ~3min under KubeVirt.
mkdir -p /etc/cloud/cloud.cfg.d
cat > /etc/cloud/cloud.cfg.d/99-nocloud.cfg <<'EOF'
datasource_list: [ NoCloud, None ]
EOF

# Chantier 1: kasm-user is no longer baked into the image. The Selkies stack
# creates its <username> account via cloud-init users/groups; the KasmVNC
# rollback path recreates kasm-user on the fly in the agent (kasmconfig).
# Removing the uid-1000 account here means the local-mode fallback uid 1000
# no longer collides with a pre-existing account.

apt-get update
apt-get install -y \
  xfce4 \
  xfce4-terminal \
  xinit \
  xserver-xorg-video-dummy \
  ssl-cert \
  curl \
  wget \
  dbus-x11 \
  qemu-guest-agent \
  nfs-common \
  xprintidle \
  util-linux

# xprintidle above is what kube-vdi-agent's activity leg (internal/agent/
# activity) shells out to for the visual-idle signal. Without it the detector
# errors out every tick and only CPU load or an active tmux/screen keeps a
# session alive - a user reading a document gets swept as idle.

systemctl enable qemu-guest-agent || true

curl -L "${KASMVNC_DEB_URL}" -o /tmp/kasmvnc.deb
apt-get install -y /tmp/kasmvnc.deb
rm -f /tmp/kasmvnc.deb

# kasmvnc.service and its config script are no longer baked into the image —
# kube-vdi-agent owns both, applying them continuously from the heartbeat
# leg (AD-4, Story 9.3). The image's job stops at installing the
# kasmvncserver package (the kasm-user account is created on the fly by the
# agent's KasmVNC rollback path, see internal/agent/kasmconfig).

# POC Selkies : serveur de streaming + Xvfb ; KasmVNC reste installé pour
# le rollback (VDI_DESKTOP_STACK=kasmvnc).
apt-get install -y xvfb python3-venv python3-pip
getent group vdi-selkies >/dev/null || groupadd --gid 1500 vdi-selkies
getent passwd vdi-selkies >/dev/null || useradd --uid 1500 --gid 1500 \
  --no-create-home --home-dir /var/lib/vdi --shell /usr/sbin/nologin vdi-selkies
usermod -aG ssl-cert vdi-selkies || true
install -d -m 0755 -o root -g root /var/lib/vdi
install -d -m 0700 -o vdi-selkies -g vdi-selkies /var/lib/vdi/recordings
python3 -m venv /opt/selkies/venv
/opt/selkies/venv/bin/pip install --no-cache-dir "selkies==${SELKIES_VERSION}"
