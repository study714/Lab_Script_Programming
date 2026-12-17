#!/usr/bin/env bash
# Thực nghiệm 1: phát hiện host và các kỹ thuật quét cổng.
#   sudo scans/tn1/run.sh off|on      (trạng thái ufw trên Ubuntu, chỉ dùng để đặt tên file)
# Chạy trên Kali từ gốc repo. Mọi lệnh kèm -n --reason -oN -oX (-n: không tra DNS ngược ra ngoài lab).
set -euo pipefail

S=${1:-}
case "$S" in off|on) ;; *) echo "usage: $0 off|on" >&2; exit 2 ;; esac
T=192.168.56.20
NET=192.168.56.0/24
P7=21,22,80,443,1883,6379,8888
OUT=scans/tn1
cd "$(dirname "$0")/../.."

run() { local name=$1; shift
  echo ">>> nmap $* ($name)"
  nmap -n "$@" --reason -oN "$OUT/$name.nmap" -oX "$OUT/$name.xml" | { grep -E '^(Nmap scan report|Host is|PORT|[0-9]+/(tcp|udp)|Not shown|Nmap done)' || true; }  # || true chỉ cho grep; pipefail giữ mã lỗi của nmap
}

# Phát hiện host: ARP (mặc định trong LAN) rồi ICMP echo khi tắt ARP.
run "t1-sn-arp-$S"  -sn "$NET"
run "t1-sn-icmp-$S" -sn -PE --disable-arp-ping "$NET"

# Các kỹ thuật quét TCP trên 7 cổng của lab.
for t in sS sT sA sF sN sX; do
  run "t1-$t-$S" "-$t" -Pn -p "$P7" "$T"
done

# UDP: 161 (SNMP), 53/123 (không dịch vụ), 9999 (cổng probe).
run "t1-sU-$S" -sU -Pn -p 53,123,161,9999 "$T"

# --packet-trace trên 2 cổng (1 mở, 1 đóng/lọc) để giải thích từng trạng thái.
echo ">>> packet-trace"
nmap -n -sS -Pn -p 21,8888 --packet-trace --reason -oN "$OUT/t1-trace-$S.nmap" -oX "$OUT/t1-trace-$S.xml" "$T" > "$OUT/t1-trace-$S.txt" 2>&1
grep -E '^(SENT|RCVD)' "$OUT/t1-trace-$S.txt" | head -8
