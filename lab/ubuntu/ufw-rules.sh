#!/usr/bin/env bash
# Bộ luật ufw của lab:  sudo ufw-rules.sh base|probe|fixed
#   base  : phần chung + luật SAI cố ý cho phép tới Redis 6379 khi cổng nguồn là 53 (W6)
#   probe : base + mở 8888/tcp và 9999/udp (không có dịch vụ → cổng TCP/UDP "closed" cho -O)
#   fixed : phần chung, bỏ luật cổng nguồn 53
# Trạng thái "off": sudo ufw disable
set -euo pipefail

mode=${1:-}
case "$mode" in base|probe|fixed) ;; *) echo "usage: $0 base|probe|fixed" >&2; exit 2 ;; esac
[ "$(id -u)" = 0 ] || { echo "cần root" >&2; exit 2; }

ufw --force reset >/dev/null          # cũng tắt ufw; luật được nạp lại từ đầu
ufw default deny incoming >/dev/null
ufw default allow outgoing >/dev/null
ufw logging low >/dev/null

# Phần chung — mở 22 trước khi bật để không mất SSH.
for r in 22/tcp 21/tcp 21100:21110/tcp 80/tcp 443/tcp 1883/tcp 161/udp; do
  ufw allow "$r" >/dev/null
done

if [ "$mode" != fixed ]; then
  ufw allow proto tcp from any port 53 to any port 6379 comment 'W6 luat sai: tin cong nguon 53' >/dev/null
fi
if [ "$mode" = probe ]; then
  ufw allow 8888/tcp comment 'probe: TCP closed cho -O' >/dev/null
  ufw allow 9999/udp comment 'probe: UDP closed cho -O' >/dev/null
fi

ufw --force enable >/dev/null
echo "ufw: chế độ $mode"
