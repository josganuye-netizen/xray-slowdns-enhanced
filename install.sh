#!/usr/bin/env bash
set -e
DIR="/opt/xray-enhanced"
mkdir -p "$DIR" && cd "$DIR"

echo "[1/4] Mengunduh Xray-core terbaru..."
curl -fsSL "https://github.com/XTLS/Xray-core/releases/latest/download/Xray-linux-64.zip" -o xray.zip
unzip -qo xray.zip xray geoip.dat geosite.dat && chmod +x xray && rm -f xray.zip

echo "[2/4] Mengunduh Wrapper & Panel..."
RAW="https://raw.githubusercontent.com/josganuye-netizen/xray-slowdns-enhanced/main"
curl -fsSL "${RAW}/proxy.py" -o proxy.py
curl -fsSL "${RAW}/panel.py" -o panel.py
chmod +x proxy.py panel.py

if [ ! -f panel_state.json ]; then
  UUID=$(./xray uuid)
  KEYS=$(./xray x25519)
  PRIV=$(echo "$KEYS" | awk '/Private/ {print $NF}')
  PUB=$(echo "$KEYS" | awk '/Public/ {print $NF}')
  PASS=$(head -c 6 /dev/urandom | od -An -tx1 | tr -d ' \n')
  printf '{"admin_user":"admin","admin_pass":"%s","xray_domain":"%s","ns_domain":"%s","priv_key":"%s","pub_key":"%s","wrapper_port":8080,"slowdns_port":5300,"users":[{"name":"admin-vless","uuid":"%s","expired":"2027-12-31"}]}\n' \
    "$PASS" "${XRAY_DOMAIN:-xray.domainkamu.my.id}" "${NS_DOMAIN:-ns.domainkamu.my.id}" "$PRIV" "$PUB" "$UUID" > panel_state.json
fi

echo "[3/4] Redirect UDP 53 -> 5300..."
iptables -t nat -C PREROUTING -p udp --dport 53 -j REDIRECT --to-ports 5300 2>/dev/null || \
iptables -t nat -A PREROUTING -p udp --dport 53 -j REDIRECT --to-ports 5300 2>/dev/null || true

echo "[4/4] Menjalankan layanan..."
printf '#!/usr/bin/env bash\ncd /opt/xray-enhanced\npkill -f "/opt/xray-enhanced/xray" 2>/dev/null || true\npkill -f "/opt/xray-enhanced/proxy.py" 2>/dev/null || true\npkill -f "/opt/xray-enhanced/panel.py" 2>/dev/null || true\npython3 -c "import panel; panel.sync_xray_config(panel.load_state())"\nnohup ./xray run -c config.json > xray.log 2>&1 &\nnohup python3 proxy.py > proxy.log 2>&1 &\nnohup python3 panel.py > panel.log 2>&1 &\n' > start.sh
chmod +x start.sh && ./start.sh

IP=$(curl -4 -fsS --max-time 4 https://api.ipify.org 2>/dev/null || echo "IP-VPS")
PASS=$(python3 -c 'import json;print(json.load(open("panel_state.json"))["admin_pass"])')
PUB=$(python3 -c 'import json;print(json.load(open("panel_state.json"))["pub_key"])')
echo "==========================================="
echo "URL Panel  : http://${IP}:8888"
echo "Login      : admin / ${PASS}"
echo "Public Key : ${PUB}"
echo "==========================================="
