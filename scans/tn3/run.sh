#!/usr/bin/env bash
# Thực nghiệm 3: kiểm tra bảo mật bằng NSE (ufw base). Chạy trên Kali từ gốc repo.
#   sudo scans/tn3/run.sh nhom      # default / safe-không-broadcast / vuln
#   sudo scans/tn3/run.sh dichvu    # các script chọn theo answer-key.md
#   sudo scans/tn3/run.sh trace     # --script-trace cho một script (ftp-anon)
# Cần Internet cho vulners (bật card NAT của Kali trước).
set -euo pipefail

T=192.168.56.20
PT=T:21,22,80,443,1883,6379,8888,U:161
OUT=scans/tn3
BASE=(-n -sS -sU -sV -Pn -p "$PT" --reason)
cd "$(dirname "$0")/../.."

run() { local name=$1; shift
  echo ">>> nmap $* ($name)"
  nmap "${BASE[@]}" "$@" -oN "$OUT/$name.nmap" -oX "$OUT/$name.xml" "$T" > /dev/null
  grep -E 'Nmap done' "$OUT/$name.nmap" || true
}

case "${1:-}" in
  nhom)
    run t3-default --script default
    # Loại broadcast: các script này dò cả mạng chứ không chỉ mục tiêu.
    run t3-safe    --script "safe and not broadcast"
    run t3-vuln    --script vuln
    ;;
  dichvu)
    run t3-dichvu --script "ftp-anon,ssh-auth-methods,ssh2-enum-algos,http-server-header,http-enum,vulners,ssl-enum-ciphers,mqtt-subscribe,snmp-info,snmp-sysdescr,redis-info" \
                  --script-args "mqtt-subscribe.topic=#"
    ;;
  trace)
    nmap -n -sS -Pn -p 21 --script ftp-anon --script-trace "$T" -oN "$OUT/t3-trace.nmap" -oX "$OUT/t3-trace.xml" > "$OUT/t3-trace.txt" 2>&1
    grep -cE 'NSOCK|NSE:' "$OUT/t3-trace.txt"
    ;;
  *) echo "usage: $0 nhom|dichvu|trace" >&2; exit 2 ;;
esac
