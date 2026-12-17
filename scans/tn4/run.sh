#!/usr/bin/env bash
# Thực nghiệm 4: tốc độ quét và luật tường lửa theo cổng nguồn (ufw base suốt task).
# Chạy trên Kali từ gốc repo.
#   sudo scans/tn4/run.sh timing    # -T1..-T5 và --min-rate 1000 trên 7 cổng
#   sudo scans/tn4/run.sh t0        # -T0 chỉ trên 2 cổng (ước tính ~10 phút; chạy nền)
#   sudo scans/tn4/run.sh range     # dải 1–1000 với -T2..-T5 (T0/T1 trên 1000 cổng mất hàng giờ — R2)
#   sudo scans/tn4/run.sh g53       # luật ufw sai: -g 53 (R5)
#   sudo scans/tn4/run.sh evasion   # -f và -D, đối chiếu với /var/log/ufw.log phía mục tiêu
set -euo pipefail

T=192.168.56.20
P7=21,22,80,443,1883,6379,8888
OUT=scans/tn4
cd "$(dirname "$0")/../.."

run() { local name=$1; shift
  echo ">>> nmap $* ($name)"
  nmap -n -Pn --reason "$@" -oN "$OUT/$name.nmap" -oX "$OUT/$name.xml" "$T" > /dev/null
  grep -E '^[0-9]+/(tcp|udp)|Nmap done' "$OUT/$name.nmap" | grep -vE 'filtered +[a-z-]+ +no-response$' || true
}

case "${1:-}" in
  timing)
    for t in 1 2 3 4 5; do run "t4-p7-T$t" -sS "-T$t" -p "$P7"; done
    run t4-p7-minrate -sS --min-rate 1000 -p "$P7"
    ;;
  t0)
    run t4-p2-T0 -sS -T0 -p 21,22
    ;;
  range)
    for t in 2 3 4 5; do run "t4-1000-T$t" -sS "-T$t" -p 1-1000; done
    ;;
  g53)
    run t4-g53-khong -sS -p 6379             # cổng nguồn ngẫu nhiên → filtered
    run t4-g53-co    -sS -g 53 -p 6379       # cổng nguồn 53 → open
    run t4-g53-sV    -sS -sV -g 53 -p 6379   # -sV/NSE không dùng -g → không lấy được phiên bản
    # Minh họa truy cập thật bằng ncat từ cổng nguồn 53 (cần root).
    printf 'INFO server\r\nQUIT\r\n' | timeout 5 ncat -p 53 "$T" 6379 \
      | tr -d '\r' | grep -E '^(redis_version|redis_mode|os|tcp_port):' | tee "$OUT/t4-ncat-p53.txt"
    ;;
  evasion)
    run t4-frag  -sS -f -p 21,6379,8888
    run t4-decoy -sS -D 192.168.56.50,192.168.56.60,ME -p 21,6379,8888
    ;;
  *) echo "usage: $0 timing|t0|range|g53|evasion" >&2; exit 2 ;;
esac
