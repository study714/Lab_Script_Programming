# TN2 — Nhận diện hệ điều hành (`-O`)

Mục tiêu thật: Ubuntu Server 24.04.5, nhân **Linux 6.8.0-147-generic**; 5 dịch vụ chạy trong Docker dùng `network_mode: host`.
Lệnh chung: `nmap -n -sS -sU -O -Pn -p T:21,22,80,443,1883,6379,8888,U:9999` (Nmap 7.991, Kali 2026.3).

| Điều kiện | Cổng TCP closed | Cổng UDP closed | Kết quả | Thời gian |
|---|---|---|---|---|
| ufw `base` (`t2-O-base`) | không (8888 filtered) | không (9999 open\|filtered) | Cảnh báo *"OSScan results may be unreliable because we could not find at least 1 open and 1 closed port"*; vẫn in phỏng đoán: **Linux 4.15–5.19 (96%)**, Linux 5.0–5.14 (96%)… | 5,85 s |
| ufw `probe` (`t2-O-probe`) | 8888 | 9999 | *"No exact OS matches for host"*, không in phỏng đoán | 13,51 s |
| ufw `off` (`t2-O-off`) | 8888 | 9999 | *"No exact OS matches for host"*, không in phỏng đoán | 11,92 s |
| ufw `probe` + `--osscan-guess` (`t2-O-probe-guess`, chạy bổ sung) | 8888 | 9999 | **Linux 5.0–5.14 (98%)**, MikroTik RouterOS 7.2–7.5 (98%)…; khoảng chứa nhân thật **Linux 5.14–6.8: 94%** | — |

## Nhận xét

- Kết quả **khác dự đoán của kế hoạch**: kế hoạch cho rằng `probe`/`off` sẽ "đoán Linux với độ tin cậy cao hơn". Thực tế, khi đủ điều kiện (có cổng open + closed TCP + closed UDP), Nmap chỉ in kết quả *khớp chính xác*, và vân tay của nhân 6.8 trên lab không khớp chính xác mục nào trong `nmap-os-db`, nên không in gì. Ngược lại, ở `base` Nmap tự chuyển sang chế độ phỏng đoán vì điều kiện không lý tưởng.
- Khi bật `--osscan-guess` trong điều kiện lý tưởng, độ tin cậy cao nhất tăng từ 96% lên 98%, tức cổng closed **có** làm phép so khớp tốt hơn — nhưng phỏng đoán đứng đầu (Linux 5.0–5.14) vẫn lệch nhân thật (6.8); khoảng đúng chỉ đạt 94%. Kết luận: `-O` xác định đúng **họ** hệ điều hành (Linux) chứ không xác định chính xác phiên bản nhân, và có thể nhầm với thiết bị dùng nhân Linux (MikroTik, OpenWrt).
- Mọi phỏng đoán đều là của **một** nhân: các dịch vụ trong container (`network_mode: host`) dùng chung ngăn xếp TCP/IP của Ubuntu, nên `-O` không phân biệt được dịch vụ chạy trong Docker hay trực tiếp.

## `-A` (ufw `probe`, `t2-A-probe`, 36,27 s)

- Phiên bản 5 dịch vụ trùng `-sV` mức 7; `Service Info: OSs: Unix, Linux; CPE: cpe:/o:linux:linux_kernel` — vsftpd, Apache, nginx, Mosquitto (trong container Debian/Alpine) và OpenSSH (trên Ubuntu) đều quy về **cùng một nhân Linux**.
- Một script NSE trong `-A` cố phân giải `scanme.nmap.org` và báo *"Temporary failure in name resolution"*: xác nhận Kali không ra được Internet trong lúc quét (card NAT đã ngắt).
