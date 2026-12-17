#!/usr/bin/env bash
# Thực nghiệm 2: nhận diện dịch vụ và hệ điều hành. Chạy trên Kali từ gốc repo.
#   sudo scans/tn2/run.sh sv                 # -sV ở intensity 0, 7, 9 (+ UDP 161); ufw base
#   sudo scans/tn2/run.sh os base|probe|off  # -O ở trạng thái ufw tương ứng
#   sudo scans/tn2/run.sh a                  # -A; ufw probe
set -euo pipefail

T=192.168.56.20
P7=21,22,80,443,1883,6379,8888
OUT=scans/tn2
cd "$(dirname "$0")/../.."

run() { local name=$1; shift
  echo ">>> nmap $* ($name)"
  nmap -n "$@" --reason -oN "$OUT/$name.nmap" -oX "$OUT/$name.xml" | { grep -E '^([0-9]+/(tcp|udp)|Running|OS details|Aggressive OS|No exact|Too many|Warning|Device type|OS CPE|Service Info|Nmap done)' || true; }  # || true chỉ cho grep; pipefail giữ mã lỗi của nmap
}

case "${1:-}" in
  sv)
    for i in 0 7 9; do run "t2-sV$i" -sV --version-intensity "$i" -Pn -p "$P7" "$T"; done
    run t2-sUV -sU -sV -Pn -p 161 "$T"
    ;;
  os)
    s=${2:-}; case "$s" in base|probe|off) ;; *) echo "os base|probe|off" >&2; exit 2 ;; esac
    # TCP: 7 cổng lab; UDP 9999 để -O có cổng UDP closed (chỉ closed khi ufw probe/off).
    run "t2-O-$s" -sS -sU -O -Pn -p "T:$P7,U:9999" "$T"
    ;;
  a)
    run t2-A-probe -A -Pn -p "T:$P7,U:9999" -sS -sU "$T"
    ;;
  *) echo "usage: $0 sv | os base|probe|off | a" >&2; exit 2 ;;
esac
