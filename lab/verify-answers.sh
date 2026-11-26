#!/usr/bin/env bash
# shellcheck disable=SC2329  # các hàm kiểm tra được gọi gián tiếp qua: timeout bash -c "$fn"
# Kiểm tra đáp án của lab, ĐỘC LẬP với Nmap (đóng vai "bộ test" của lab).
#
#   sudo lab/verify-answers.sh [--expect vulnerable|fixed] [TARGET]
#
# Mặc định: --expect vulnerable, TARGET=192.168.56.20.
# Mỗi kiểm tra in "PASS|FAIL <ID> <mô tả>"; mã thoát = số dòng FAIL.
#
# Quy ước của mỗi hàm kiểm tra:
#   0 = cấu hình yếu CÒN tồn tại, 1 = cấu hình yếu ĐÃ hết,
#   khác (thiếu công cụ, kết quả nửa vời, quá thời gian) = không kết luận → luôn FAIL.
#   vulnerable: PASS khi 0 · fixed: PASS khi 1 · F1: PASS khi 1 ở cả hai chế độ.
# Cần root vì W6/F1 gán cổng nguồn 53.
set -u

MODE=vulnerable
T=192.168.56.20
while [ $# -gt 0 ]; do
  case "$1" in
    --expect) MODE=${2:-}; shift 2 ;;
    -h|--help) sed -n '2,15p' "$0"; exit 0 ;;
    *) T=$1; shift ;;
  esac
done
case "$MODE" in vulnerable|fixed) ;; *) echo "sai --expect: $MODE" >&2; exit 100 ;; esac
export T

# --- tiện ích -------------------------------------------------------------
# Nguyên tắc: "đã vá" (1) chỉ khi có BẰNG CHỨNG dịch vụ còn sống và đang từ chối;
# dịch vụ chết, lỗi cục bộ, thiếu công cụ → không kết luận (2) → FAIL ở cả hai chế độ.
need() { command -v "$1" >/dev/null 2>&1 || return 2; }   # thiếu công cụ → 2
# tri ĐẦU_RA MẪU_YẾU MẪU_ĐÃ_VÁ: khớp mẫu yếu → 0; khớp mẫu đã vá → 1; còn lại → 2.
tri() { grep -Eiq -- "$2" <<<"$1" && return 0; grep -Eiq -- "$3" <<<"$1" && return 1; return 2; }
# Nhiều điều kiện cùng thuộc một mã lỗi: tất cả yếu → 0, tất cả hết → 1, lẫn lộn → 2
# (vá một nửa không được tính là đã vá, cũng không được tính là còn nguyên lỗi).
agree() { local x all0=1 all1=1
  for x in "$@"; do [ "$x" = 0 ] || all0=0; [ "$x" = 1 ] || all1=0; done
  [ "$all0" = 1 ] && return 0; [ "$all1" = 1 ] && return 1; return 2; }

# Gửi "PING" tới Redis, tùy chọn cố định cổng nguồn (0 = cổng ngẫu nhiên).
# Mã thoát: 0 +PONG · 4 -NOAUTH (cần mật khẩu) · 5 hết giờ (bị DROP) · 6 bị từ chối/lỗi mạng
#           · 7 trả lời khác · 3 không bind được cổng nguồn (thiếu root, cổng bận).
redis_ping() {
  python3 - "$T" "$1" <<'PY'
import socket, sys
t, src = sys.argv[1], int(sys.argv[2])
s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.settimeout(4)
try:
    if src: s.bind(("", src))
except OSError:
    sys.exit(3)
try:
    s.connect((t, 6379)); s.sendall(b"PING\r\n"); data = s.recv(64)
except TimeoutError:
    sys.exit(5)
except OSError:
    sys.exit(6)
sys.exit(0 if data.startswith(b"+PONG") else 4 if data.startswith(b"-NOAUTH") else 7)
PY
}

# --- 8 kiểm tra -----------------------------------------------------------
# W1 FTP ẩn danh: liệt kê /pub/ (đi qua kênh dữ liệu passive 21100–21110).
#    Đã vá = server trả lời và từ chối đăng nhập ẩn danh (mã 530).
w1() { need curl || return 2
  tri "$(curl -sv --max-time 8 "ftp://$T/pub/" 2>&1)" 'readme\.txt' '^< 530'; }

# W2 SSH, 3 phép thử riêng: (a) server mời xác thực bằng password; (b) chấp nhận aes128-cbc;
#    (c) chấp nhận hmac-sha1. (b)/(c) "chấp nhận" = đi tới bước xác thực (Permission denied);
#    "đã vá" = "no matching cipher/MAC". Thử riêng để bắt trường hợp chỉ vá một phần
#    (vd. bỏ CBC nhưng hmac-sha1 vẫn nằm trong danh sách mặc định của OpenSSH).
#    (c) phải kèm cipher KHÔNG phải AEAD (aes128-ctr): với chacha20-poly1305/aes-gcm,
#    OpenSSH bỏ qua thỏa thuận MAC nên -m hmac-sha1 luôn "qua".
w2() { need ssh || return 2
  local o=(-o BatchMode=yes -o ConnectTimeout=3 -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null)
  tri "$(ssh "${o[@]}" -o PreferredAuthentications=none "labuser@$T" true 2>&1)" \
      'Permission denied \([^)]*password' 'Permission denied \(publickey\)'; local a=$?
  tri "$(ssh "${o[@]}" -c aes128-cbc "labuser@$T" true 2>&1)" 'Permission denied' 'no matching cipher'; local b=$?
  tri "$(ssh "${o[@]}" -c aes128-ctr -m hmac-sha1 "labuser@$T" true 2>&1)" 'Permission denied' 'no matching MAC'; local c=$?
  agree "$a" "$b" "$c"; }

# W3 Apache 2.4.49 + Indexes. Đã vá = vẫn là Apache nhưng khác 2.4.49, và /files/ trả 403/404.
w3() { need curl || return 2
  tri "$(curl -sI --max-time 4 "http://$T/")" '^Server: Apache/2\.4\.49' '^Server: Apache/'; local a=$?
  tri "$(curl -s --max-time 4 -w '\nHTTP_STATUS=%{http_code}' "http://$T/files/")" \
      'Index of /files' 'HTTP_STATUS=(403|404)'; local b=$?
  agree "$a" "$b"; }

# W4 TLS 1.0: OpenSSL 3 phía client phải hạ SECLEVEL, nếu không sẽ báo nhầm "không lỗi" (R4).
# -tls1 ép giao thức; thành công = dòng "New, <...>, Cipher is <mã>" (không phải "(NONE)").
# Không so tên giao thức trên dòng New: đó là phiên bản TỐI THIỂU của bộ mã (vd. SSLv3
# cho AES256-SHA), không phải giao thức đã thỏa thuận. Khi thất bại s_client vẫn in
# "Protocol : TLSv1" nên cũng không dựa vào dòng Protocol.
# Đã vá = TLS 1.0 thất bại NHƯNG TLS 1.2 bắt tay được (dịch vụ còn sống).
w4() { need openssl || return 2
  local ok='^New, .*Cipher is [^(]'
  grep -Eq "$ok" <<<"$(echo | timeout 6 openssl s_client -connect "$T:443" -tls1 -cipher 'DEFAULT:@SECLEVEL=0' 2>&1)" && return 0
  grep -Eq "$ok" <<<"$(echo | timeout 6 openssl s_client -connect "$T:443" -tls1_2 2>&1)" && return 1
  return 2; }

# W5 MQTT ẩn danh: publish QoS 1 (chờ PUBACK) không cần tài khoản.
#    Đã vá = broker trả lời "not authorised" (không phải mất kết nối).
w5() { need mosquitto_pub || return 2
  local out; out=$(timeout 8 mosquitto_pub -h "$T" -t lab/verify -m x -q 1 2>&1) && return 0
  grep -Eiq 'not authori[sz]ed' <<<"$out" && return 1; return 2; }

# W6 Redis không mật khẩu, chỉ lọt qua luật ufw sai (cổng nguồn 53).
#    Đã vá = bị DROP (bỏ luật sai) hoặc đòi mật khẩu (-NOAUTH). Bị từ chối/lỗi cục bộ → 2.
w6() { need python3 || return 2; redis_ping 53
  case $? in 0) return 0 ;; 4|5) return 1 ;; *) return 2 ;; esac; }

# W7 SNMP community public: đọc được sysDescr.
#    Đã vá = public không trả lời NHƯNG agent vẫn sống (SNMPv3 discovery: "Unknown user name").
w7() { need snmpget || return 2
  snmpget -v2c -c public -t 2 -r 1 "$T" 1.3.6.1.2.1.1.1.0 2>/dev/null | grep -q STRING && return 0
  snmpget -v3 -l noAuthNoPriv -u verify -t 2 -r 1 "$T" 1.3.6.1.2.1.1.1.0 2>&1 | grep -q 'Unknown user name' && return 1
  return 2; }

# F1 luật tường lửa: Redis từ cổng nguồn thường phải bị DROP (hết giờ → 1).
#    Vào được (PONG/NOAUTH/trả lời khác) → 0; bị từ chối/lỗi cục bộ → 2.
f1() { need python3 || return 2; redis_ping 0
  case $? in 5) return 1 ;; 0|4|7) return 0 ;; *) return 2 ;; esac; }

export -f need tri agree redis_ping w1 w2 w3 w4 w5 w6 w7 f1

FAILS=0
check() {  # check ID MÔ_TẢ HÀM
  local id=$1 desc=$2 fn=$3 rc want
  timeout 15 bash -c "$fn" 2>/dev/null; rc=$?
  if [ "$id" = F1 ] || [ "$MODE" = fixed ]; then want=1; else want=0; fi
  if [ "$rc" = "$want" ]; then echo "PASS $id $desc"
  else echo "FAIL $id $desc (rc=$rc)"; FAILS=$((FAILS + 1)); fi
}

[ "$(id -u)" = 0 ] || echo "cảnh báo: không chạy bằng root → W6 không kết luận được" >&2

# Ở chế độ fixed, "lệnh thất bại" mới là PASS — nên phải chắc mục tiêu đang sống,
# nếu không máy tắt cũng ra 8/8 PASS.
# shellcheck disable=SC2016  # $T giãn trong shell con (đã export)
if [ "$MODE" = fixed ] && ! timeout 4 bash -c 'exec 3<>/dev/tcp/$T/22' 2>/dev/null; then
  echo "FAIL PRE mục tiêu $T không trả lời cổng 22 — không thể kết luận chế độ fixed"
  exit 1
fi

check W1 "FTP cho đăng nhập ẩn danh"                      w1
check W2 "SSH cho mật khẩu + CBC/hmac-sha1"               w2
check W3 "Apache 2.4.49 + liệt kê thư mục"                w3
check W4 "HTTPS chấp nhận TLS 1.0"                        w4
check W5 "MQTT cho kết nối ẩn danh"                       w5
check W6 "Redis không mật khẩu, lọt qua cổng nguồn 53"    w6
check W7 "SNMP community public"                          w7
check F1 "Redis bị chặn khi dùng cổng nguồn thường"       f1
exit "$FAILS"
