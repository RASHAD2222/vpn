#!/usr/bin/env bash
set -euo pipefail

# Run as root on Ubuntu 22.04 / 24.04 LTS
WG_IFACE="${WG_IFACE:-wg0}"
WG_PORT="${WG_PORT:-51820}"
WG_SUBNET="${WG_SUBNET:-10.8.0.1/24}"
WAN_IFACE="$(ip route show default | awk '/default/ {print $5; exit}')"

echo "[1/5] Installing WireGuard and firewall packages..."
apt-get update -y
apt-get install -y wireguard wireguard-tools ufw unbound

echo "[2/5] Enabling IPv4/IPv6 forwarding..."
cat >/etc/sysctl.d/99-nafaq-vpn.conf <<EOF
net.ipv4.ip_forward = 1
net.ipv6.conf.all.forwarding = 1
EOF
sysctl --system

echo "[3/5] Generating server WireGuard keypair..."
umask 077
mkdir -p /etc/wireguard
if [[ ! -f /etc/wireguard/server_private.key ]]; then
  wg genkey | tee /etc/wireguard/server_private.key | wg pubkey > /etc/wireguard/server_public.key
fi
SERVER_PRIV="$(cat /etc/wireguard/server_private.key)"
SERVER_PUB="$(cat /etc/wireguard/server_public.key)"

echo "[4/5] Writing /etc/wireguard/${WG_IFACE}.conf..."
cat >/etc/wireguard/${WG_IFACE}.conf <<EOF
[Interface]
Address = ${WG_SUBNET}
ListenPort = ${WG_PORT}
PrivateKey = ${SERVER_PRIV}
SaveConfig = false

# NAT masquerading for client outbound traffic
PostUp = iptables -A FORWARD -i %i -j ACCEPT; iptables -A FORWARD -o %i -j ACCEPT; iptables -t nat -A POSTROUTING -o ${WAN_IFACE} -j MASQUERADE
PostDown = iptables -D FORWARD -i %i -j ACCEPT; iptables -D FORWARD -o %i -j ACCEPT; iptables -t nat -D POSTROUTING -o ${WAN_IFACE} -j MASQUERADE
EOF

echo "[5/5] Opening UFW port and starting WireGuard..."
ufw allow OpenSSH
ufw allow ${WG_PORT}/udp
ufw --force enable

systemctl enable --now "wg-quick@${WG_IFACE}"

echo "=================================================="
echo "WireGuard server ready on ${WAN_IFACE}:${WG_PORT}/udp"
echo "Server Public Key: ${SERVER_PUB}"
echo "Verify with: wg show"
echo "=================================================="
