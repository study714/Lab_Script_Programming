# TN4 — Tốc độ quét và luật tường lửa theo cổng nguồn

ufw ở chế độ `base` suốt thực nghiệm. Số liệu: `results/tn4-timing.csv`, `results/tn4-ufwlog.txt`, `scans/tn4/`.

> **Múi giờ:** khi chạy T8–T13, Kali để múi giờ `America/New_York` (EST, −05:00), còn Ubuntu ghi `ufw.log` theo +07:00. Vì vậy giờ trong header `# Nmap … scan initiated` của mọi file `scans/tn*/*.nmap` **chậm hơn `ufw.log` đúng 12 giờ**. Ví dụ: `t4-frag` bắt đầu lúc `Wed Nov 25 11:15:55` (EST), tương ứng với dòng `2026-11-25T23:15:55+07:00` trong `tn4-ufwlog.txt`. Từ 26/11/2026, Kali đã đặt múi giờ `Asia/Ho_Chi_Minh` (`lab/vm/kali-setup.sh`); kết quả cũ giữ nguyên như khi quan sát.

## 1. Mẫu thời gian (R2)

| Bộ | T0 | T1 | T2 | T3 | T4 | T5 | `--min-rate 1000` | Cổng open |
|---|---|---|---|---|---|---|---|---|
| 2 cổng (21, 22) | 900,29 s | — | — | — | — | — | — | 2/2 |
| 7 cổng lab | — | 151,33 s | 5,56 s | 1,39 s | 1,40 s | 1,26 s | 0,40 s | 5/7 |
| 1–1000 | — | — | 881,07 s | 4,84 s | 4,83 s | 3,66 s | — | 4/1000 |

- Ước lượng trước khi chạy: T1/7 cổng ≈ 2–3 phút (thực tế 151 s, khớp); T2/1000 cổng ≈ 13–15 phút (thực tế 881 s, khớp); T0/2 cổng ≈ 10 phút (thực tế 900 s — Nmap chờ 5 phút trước *mỗi* gói, kể cả gói đầu). Ngoại suy theo **số gói × khoảng chờ**, dùng số gói đo được: T2/1000 cổng mất 881 s ở 0,4 s/gói ≈ 2 200 gói, khớp với ~996 cổng bị lọc × 2 lần gửi + 4 cổng open (T1/7 cổng: 151 s ≈ 10 gói × 15 s, cũng khớp). Vậy T1 trên 1000 cổng ≈ 2 000 × 15 s ≈ **8,3 giờ** và T0 ≈ 2 000 × 300 s ≈ **6,9 ngày** — không chạy (R2).
- Trên LAN, **số cổng open như nhau ở mọi mức**; T5 không bỏ sót cổng nào. Thời gian giảm từ T1 xuống T3, còn T3–T5 gần như bằng nhau vì độ trễ LAN (< 1 ms) không phải là nút thắt; phần lớn thời gian của T3–T5 là chờ hết hạn cho 2 cổng bị lọc (6379, 8888) và cho ~995 cổng bị ufw thả trong dải 1–1000.
- T0/T1/T2 chậm do *khoảng chờ cố định giữa các gói* (5 phút / 15 s / 0,4 s), không phải do mạng — mục đích là né hệ thống phát hiện xâm nhập dựa trên tốc độ.

## 2. Luật tường lửa theo cổng nguồn (R5)

| Lệnh | 6379/tcp |
|---|---|
| `-sS -p 6379` | **filtered** |
| `-sS -g 53 -p 6379` | **open** (syn-ack) |
| `-sS -sV -g 53 -p 6379` | open nhưng dịch vụ **`tcpwrapped`** — không lấy được phiên bản |
| `ncat -p 53 192.168.56.20 6379` + `INFO server` | `redis_version:7.2.17`, `os:Linux 6.8.0-147-generic` — đọc được **không cần mật khẩu** |

- Luật `ufw allow proto tcp from any port 53 to any port 6379` là lỗi cấu hình: nó tin rằng gói có cổng nguồn 53 là phản hồi DNS, nhưng kẻ tấn công tự chọn được cổng nguồn.
- `-g` chỉ áp dụng cho các gói Nmap tự tạo (quét gói thô). Dò phiên bản và NSE mở kết nối TCP bằng hệ điều hành với cổng nguồn ngẫu nhiên, nên bị chặn → `tcpwrapped`, và `redis-info` ở TN3 không chạy được. Đây là bỏ sót do giới hạn của `-g`, không phải lỗi dựng lab.

## 3. Phân mảnh (`-f`) và mồi nhử (`-D`) nhìn từ phía phòng thủ

- **`-f`**: kết quả quét không đổi (6379, 8888 vẫn filtered). Log ufw ghi các gói SYN *nguyên vẹn* với `WINDOW=1024` (dấu hiệu gói của Nmap) — netfilter ghép mảnh (`nf_defrag`) trước khi lọc, nên phân mảnh không qua được ufw và không làm mất log.
- **`-D 192.168.56.50,192.168.56.60,ME`**: mỗi gói thăm dò xuất hiện 3 lần trong log với 3 địa chỉ nguồn. Tuy nhiên ba gói có **cùng `ID` và cùng cổng nguồn** (vd. `ID=27353 SPT=39458`), nên người phân tích nhận ra đó là một nguồn thật kèm mồi; ngoài ra chỉ `.10` có thể nhận phản hồi (`.50`, `.60` không tồn tại).
- **Giới hạn ghi log của ufw** (`-m limit --limit 3/min --limit-burst 10`): lần chạy `-f`/`-D` đầu tiên (ngay sau các lần quét `-g 53`) chỉ để lại 1 dòng log vì hạn mức đã cạn; phải chờ ~3,5 phút giữa các lần mới thấy đủ. Đợt `-D` cũng dừng đúng ở 10 dòng. Nghĩa là với `logging low`, một lần quét nhanh chỉ để lại vài dòng log — phía phòng thủ thấy rất ít nếu chỉ dựa vào log ufw.
