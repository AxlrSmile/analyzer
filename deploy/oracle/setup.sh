#!/usr/bin/env bash
# One-time setup of the public demo on an Oracle Cloud Ubuntu VM (Ampere A1).
# Usage:  ./setup.sh [domain]     e.g. ./setup.sh analyzer-demo.duckdns.org
# Without a domain, <public-ip>.sslip.io is used (free, no registration).
set -euo pipefail
cd "$(dirname "$0")"

MODEL="${OLLAMA_MODEL:-qwen2.5-coder:7b}"

echo "== 1/5 Docker"
if ! command -v docker >/dev/null 2>&1; then
  sudo apt-get update -y
  sudo apt-get install -y docker.io docker-compose-v2 openssl curl netfilter-persistent
  sudo usermod -aG docker "$USER"
fi
DOCKER="sudo docker"

echo "== 2/5 Firewall (Oracle Ubuntu images reject 80/443 by default)"
for port in 80 443; do
  if ! sudo iptables -C INPUT -p tcp -m state --state NEW --dport "$port" -j ACCEPT 2>/dev/null; then
    sudo iptables -I INPUT 6 -p tcp -m state --state NEW --dport "$port" -j ACCEPT
  fi
done
sudo netfilter-persistent save >/dev/null 2>&1 || true

echo "== 3/5 Address and password"
if [ ! -f .env ]; then
  DOMAIN="${1:-}"
  if [ -z "$DOMAIN" ]; then
    IP="$(curl -fsS https://api.ipify.org)"
    DOMAIN="${IP//./-}.sslip.io"
  fi
  PASSWORD="$(openssl rand -base64 18 | tr -d '/+=' | cut -c1-20)"
  HASH="$($DOCKER run --rm caddy:2 caddy hash-password --plaintext "$PASSWORD")"
  umask 077
  cat > .env <<EOF
SITE_ADDRESS=$DOMAIN
DEMO_USER=demo
DEMO_PASSWORD_HASH='$HASH'
OLLAMA_MODEL=$MODEL
EOF
  printf 'URL: https://%s\nUser: demo\nPassword: %s\n' "$DOMAIN" "$PASSWORD" > "$HOME/analyzer-demo-credentials.txt"
  chmod 600 "$HOME/analyzer-demo-credentials.txt"
fi

echo "== 4/5 Build and model download (first time: 10-20 min)"
$DOCKER compose build
$DOCKER compose up -d ollama
sleep 5
$DOCKER compose exec -T ollama ollama pull "$MODEL"

echo "== 5/5 Start"
$DOCKER compose up -d
echo
cat "$HOME/analyzer-demo-credentials.txt"
echo "(saved in ~/analyzer-demo-credentials.txt; the HTTPS certificate appears within a minute)"
