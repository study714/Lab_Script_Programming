#!/usr/bin/env bash
# Áp bản vá phía Ubuntu cho T13 (chạy bằng root trên Ubuntu, trong thư mục ~/lab):
#   sudo ubuntu/apply-fixes.sh
# Làm: sinh bí mật (lưu /root/lab-secrets.env), vá SSH (W2), SNMP (W7), tạo passwd MQTT (W5)
# và lab/.env cho mật khẩu Redis (W6). Sau đó chạy tiếp (theo kế hoạch):
#   docker compose -f docker-compose.yml -f docker-compose.fixed.yml up -d
#   sudo ufw-rules.sh fixed
set -euo pipefail
[ "$(id -u)" = 0 ] || { echo "cần root" >&2; exit 2; }
cd "$(dirname "$0")/.."            # ~/lab

SECRETS=/root/lab-secrets.env
if [ ! -f "$SECRETS" ]; then
  umask 077
  { echo "MQTT_USER=labuser"
    echo "MQTT_PASS=$(openssl rand -hex 12)"
    echo "REDIS_PASSWORD=$(openssl rand -hex 16)"
    echo "SNMP_COMMUNITY=$(openssl rand -hex 8)"; } > "$SECRETS"
fi
# shellcheck source=/dev/null
. "$SECRETS"

# W2 — SSH chỉ dùng khóa, bỏ thuật toán yếu
rm -f /etc/ssh/sshd_config.d/10-lab-weak.conf
cp ubuntu/10-lab-fixed.conf /etc/ssh/sshd_config.d/10-lab-fixed.conf
sshd -t
systemctl restart ssh

# W7 — SNMP: community ngẫu nhiên, chỉ từ localhost
sed "s/__SNMP_COMMUNITY__/$SNMP_COMMUNITY/" ubuntu/snmpd-fixed.conf.tmpl > /etc/snmp/snmpd.conf
systemctl restart snmpd

# W5 — passwd của Mosquitto (định dạng băm của mosquitto_passwd)
docker run --rm eclipse-mosquitto:2.0 sh -c \
  "mosquitto_passwd -b -c /tmp/p '$MQTT_USER' '$MQTT_PASS' >/dev/null 2>&1; cat /tmp/p" > mqtt/passwd
chown 1883:1883 mqtt/passwd; chmod 600 mqtt/passwd

# W6 — mật khẩu Redis cho docker compose
umask 077
echo "REDIS_PASSWORD=$REDIS_PASSWORD" > .env
chown labuser:labuser .env

echo "apply-fixes: SSH, SNMP, passwd MQTT, .env Redis — xong (bí mật ở $SECRETS)"
