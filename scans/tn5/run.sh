#!/usr/bin/env bash
# Thực nghiệm 5: quét trước/sau khi vá bằng ĐÚNG một bộ lệnh, để Ndiff so sánh.
#   sudo scans/tn5/run.sh before|after
# Dải cổng cố định $PT (không để -sU quét 1000 cổng). Cần Internet cho vulners.
set -euo pipefail

S=${1:-}
case "$S" in before|after) ;; *) echo "usage: $0 before|after" >&2; exit 2 ;; esac
T=192.168.56.20
PT=T:21,22,80,443,1883,6379,8888,U:161
SCRIPTS="ftp-anon,ssh-auth-methods,ssh2-enum-algos,http-server-header,http-enum,vulners,ssl-enum-ciphers,mqtt-subscribe,snmp-info,snmp-sysdescr,redis-info,./nse/mqtt-anon.nse"
cd "$(dirname "$0")/../.."

nmap -n -sS -sU -sV -Pn --reason -p "$PT" \
     --script "$SCRIPTS" --script-args "mqtt-subscribe.topic=#" \
     -oN "scans/tn5/$S.nmap" -oX "scans/tn5/$S.xml" "$T" > /dev/null
grep -E '^[0-9]+/(tcp|udp)|Nmap done' "scans/tn5/$S.nmap"
