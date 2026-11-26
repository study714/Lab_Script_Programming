# Bảng đáp án lab (Phụ lục A)

Mục tiêu: `192.168.56.20` (Ubuntu Server 24.04). Mọi so sánh "đúng/sai/bỏ sót" ở Chương 3–4 dùng bảng này.
Kiểm tra độc lập với Nmap: `sudo lab/verify-answers.sh [--expect vulnerable|fixed]`.

## Cấu hình yếu

| ID | Dịch vụ / cổng | Cấu hình yếu | Phiên bản thật | Script NSE kỳ vọng phát hiện | Khắc phục (T13) |
|---|---|---|---|---|---|
| W1 | FTP 21/tcp (vsftpd, Docker) | Đăng nhập ẩn danh, đọc được `/pub/` | vsftpd 3.0.3 (Debian 3.0.3-13+b2) | `ftp-anon` | `anonymous_enable=NO` |
| W2 | SSH 22/tcp (OpenSSH, Ubuntu) | Cho xác thực bằng mật khẩu; chấp nhận `aes128-cbc`, `aes256-cbc`, `hmac-sha1` | OpenSSH 9.6p1 Ubuntu-3ubuntu13.20 | `ssh-auth-methods`, `ssh2-enum-algos` | Chỉ khóa công khai, bỏ CBC/hmac-sha1 |
| W3 | HTTP 80/tcp (Apache httpd, Docker) | Bản 2.4.49 có CVE-2021-41773/42013 (phát hiện theo phiên bản); `Options Indexes` lộ `/files/` | Apache httpd 2.4.49 (Unix) | `http-server-header`, `vulners`, `http-enum` | `httpd:2.4.62`, tắt `Indexes` |
| W4 | HTTPS 443/tcp (nginx, Docker) | Chấp nhận TLS 1.0/1.1, `ALL:@SECLEVEL=0` | nginx 1.27.5, OpenSSL 3.0.16 | `ssl-enum-ciphers` | Chỉ `TLSv1.2 TLSv1.3` |
| W5 | MQTT 1883/tcp (Mosquitto, Docker) | `allow_anonymous true`; topic giữ lại `lab/sensor/temp` | Mosquitto 2.0.23 | `mqtt-subscribe`, `mqtt-anon` (tự viết) | `allow_anonymous false` + tài khoản |
| W6 | Redis 6379/tcp (Docker) | Không mật khẩu, `protected-mode no`; chỉ vào được nhờ luật ufw sai (cổng nguồn 53) | Redis 7.2.17 | `redis-info` (bỏ sót do `-g` chỉ áp dụng quét gói thô — R5) | Đặt mật khẩu, bỏ luật ufw sai |
| W7 | SNMP 161/udp (net-snmp, Ubuntu) | Community `public` đọc được từ mạng lab | Net-SNMP 5.9.4.pre2 | `snmp-info`, `snmp-sysdescr` | Đổi community, giới hạn nguồn |

## Luật tường lửa

| ID | Luật | Kỳ vọng |
|---|---|---|
| F1 | `ufw-rules.sh base`: chỉ cho tới 6379 khi cổng nguồn là 53 | Kết nối Redis từ cổng nguồn thường **thất bại**; từ cổng nguồn 53 thành công |

## Cổng khác trong lab

| Cổng | Trạng thái | Vai trò |
|---|---|---|
| 21100–21110/tcp | mở trong ufw | Kênh dữ liệu passive của FTP |
| 8888/tcp, 9999/udp | mở trong ufw ở chế độ `probe`, không có dịch vụ | Cổng *closed* cho `-O` (TN2) |
