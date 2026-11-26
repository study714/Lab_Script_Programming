#!/usr/bin/env bash
# Test cho nse/mqtt-anon.nse (T11). Chạy trên Kali từ gốc repo, KHÔNG cần root:
#   bash tests/nse/test-mqtt-anon.sh
# Mỗi ca dựng một máy chủ thử trên 127.0.0.1:1883, gọi script và so khớp đầu ra.
# In "PASS|FAIL <ca>"; mã thoát = số ca FAIL.
set -u
cd "$(dirname "$0")/../.." || exit 99
SCRIPT=./nse/mqtt-anon.nse
FAILS=0
SRV=

# setsid: máy chủ thử có nhóm tiến trình riêng — ncat -c khi bị dừng gửi tín hiệu
# cho cả nhóm, nếu chung nhóm thì giết luôn script test.
start() { setsid "$@" >/dev/null 2>&1 </dev/null & SRV=$!
  for _ in $(seq 50); do (exec 3<>/dev/tcp/127.0.0.1/1883) 2>/dev/null && return; sleep 0.1; done
  echo "không dựng được máy chủ thử: $*" >&2; }
# Dừng cả nhóm tiến trình của máy chủ thử; chờ tối đa 2 s rồi SIGKILL.
stop() { [ -n "$SRV" ] || return 0
  kill -- -"$SRV" 2>/dev/null
  for _ in $(seq 20); do kill -0 "$SRV" 2>/dev/null || break; sleep 0.1; done
  kill -9 -- -"$SRV" 2>/dev/null
  wait "$SRV" 2>/dev/null; SRV=; }
trap stop EXIT

scan() {  # in đầu ra nmap; mã thoát 124 nếu quá 15 s
  timeout 15 nmap -n -Pn -sT -p 1883 -d --script "$SCRIPT" 127.0.0.1 2>&1
}
result() { if [ "$2" = ok ]; then echo "PASS $1"; else echo "FAIL $1 ($2)"; FAILS=$((FAILS + 1)); fi; }
engine_error() { grep -qE 'threw an error|SCRIPT ENGINE.*(ERROR|error)|stack traceback' <<<"$1"; }

# Ca anon: broker cho phép ẩn danh → anonymous_allowed: true, return_code: 0
start mosquitto -c tests/nse/mosq-anon.conf
out=$(scan)
if grep -q 'anonymous_allowed: true' <<<"$out" && grep -q 'return_code: 0' <<<"$out"; then result anon ok
else result anon "không thấy anonymous_allowed: true / return_code: 0"; fi
stop

# Ca auth: broker bắt xác thực → anonymous_allowed: false, return_code: 5
start mosquitto -c tests/nse/mosq-auth.conf
out=$(scan)
if grep -q 'anonymous_allowed: false' <<<"$out" && grep -q 'return_code: 5' <<<"$out"; then result auth ok
else result auth "không thấy anonymous_allowed: false / return_code: 5"; fi
stop

# Ca not-mqtt: dịch vụ trả chuỗi tùy ý → script im lặng, không lỗi engine
start ncat -lk 127.0.0.1 1883 -c 'echo HELLO-NOT-MQTT'
out=$(scan)
if grep -q '| mqtt-anon' <<<"$out"; then result not-mqtt "script in kết quả cho dịch vụ không phải MQTT"
elif engine_error "$out"; then result not-mqtt "lỗi engine"
else result not-mqtt ok; fi
stop

# Ca silent: dịch vụ không bao giờ trả lời → im lặng, không lỗi, nmap xong dưới 15 s
start ncat -lk 127.0.0.1 1883 -c 'sleep 30'
out=$(scan); rc=$?
if [ "$rc" = 124 ]; then result silent "nmap quá 15 s"
elif grep -q '| mqtt-anon' <<<"$out"; then result silent "script in kết quả khi không có phản hồi"
elif engine_error "$out"; then result silent "lỗi engine"
else result silent ok; fi
stop

exit "$FAILS"
