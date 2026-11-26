# Chương 4 — Ghi chú cho phần phân tích số liệu

Nguồn: `ch4-summary.csv`, `ch4-ty-le.csv`, `ch4-before-after.csv`, `dap-an-ket-qua.csv` (sinh bằng `python3 tools/ch4_report.py`).

## Quy tắc chấm (áp cho mọi dòng W của `dap-an-ket-qua.csv`)

- **đúng**: đầu ra của lần quét đó cho thấy bằng chứng của **mọi** thành phần của cấu hình yếu, đủ để người phân tích kết luận mà không phải dò thêm (kể cả khi Nmap không gắn nhãn "VULNERABLE", vd. phiên bản 2.4.49 hay danh sách thuật toán yếu).
- **một_phần**: chỉ thấy bằng chứng của một số thành phần (vd. W2 thấy CBC/hmac-sha1 nhưng không thấy password; W3 thấy phiên bản có CVE nhưng không thấy `/files/`).
- **bỏ_sót**: không có bằng chứng nào.
- Phát hiện đến từ `-sV` (probe dò phiên bản và các script nhóm `version` như `mqtt-subscribe`, `snmp-info`) **được tính** cho nhóm của lần quét đó, có ghi chú "(do -sV)" — vì mọi lần quét TN3 đều chạy kèm `-sV`.
- Tỷ lệ phát hiện chỉ đếm **đúng**; **một_phần** báo riêng. Mức W (`ch4-summary.csv`): đúng nếu ít nhất một nhóm đúng.

## Tỷ lệ phát hiện 7 cấu hình yếu

| Nhóm script | Đúng | Một phần | Tỷ lệ đúng |
|---|---|---|---|
| `default` | W1, W5 (do -sV), W7 | W3 | 3/7 (42,9%) |
| `safe and not broadcast` | W1, W5 (do -sV), W7 | W2, W3 | 3/7 (42,9%) |
| `vuln` | W3, W5 (do -sV), W7 (do -sV) | — | 3/7 (42,9%) |
| Chọn theo dịch vụ | W1, W2, W3, W4, W5, W7 | — | 6/7 (85,7%) |
| `mqtt-anon` tự viết | W5 | — | chỉ nhắm W5 — không so sánh với tỷ lệ x/7 |
| Bất kỳ nhóm nào | W1–W5, W7 | — | **6/7 (85,7%)** |

- Ba nhóm `default`/`safe`/`vuln` cùng đúng 3/7 nhưng **khác nhau về bản chất**: hai trong ba phát hiện của `vuln` (W5, W7) thực ra đến từ `-sV`, không từ script nhóm `vuln`; riêng các script nhóm `vuln` chỉ thêm W3 (CVE theo phiên bản + `/files/`). `vuln` tìm lỗ hổng có CVE/khai thác, không tìm lỗi cấu hình (FTP ẩn danh, SSH mật khẩu, TLS cũ). `safe` thấy nhiều nhất về lượng (3 đúng + 2 một phần).
- W5 và W7 có mặt ở mọi nhóm vì `-sV` luôn chạy `mqtt-subscribe` và probe SNMP với community `public`.
- W6 bị **bỏ sót ở mọi nhóm**: cổng 6379 chỉ mở với cổng nguồn 53, mà `-sV`/NSE không dùng `-g` (R5). TN4 cho thấy `-sS -g 53` vẫn thấy cổng *open* — người quét phải tự kết nối (vd. `ncat -p 53`) để xác nhận.
- Kết luận: chọn script theo dịch vụ (dựa trên kết quả `-sV`) hiệu quả hơn hẳn chạy theo nhóm (6/7 so với 3/7); W4 (TLS cũ) chỉ phát hiện được khi chủ động chọn `ssl-enum-ciphers`.

## Dương tính giả và phát hiện ngoài đáp án

| ID | Script | Vì sao |
|---|---|---|
| FP1 | `vulners` (OpenSSH 9.6p1) | So theo phiên bản upstream; Ubuntu đã vá CVE-2024-6387 bằng backport (`debian/patches/CVE-2024-6387.patch`) mà không đổi số phiên bản |
| FP2 | `http-vuln-cve2011-3192` (443) | Lỗi của Apache nhưng báo trên nginx — script chỉ dựa vào phản hồi 206 khi gửi nhiều range |
| X1 | `http-trace`, `http-methods` | Apache bật TRACE (mặc định) — phát hiện **thật** ngoài 7 cấu hình đã cài |
| X2 | `vulners` (vsftpd, nginx, Apache) | Đúng theo phiên bản upstream, chưa đối chiếu bản vá của từng gói |

## Trước/sau khi vá (TN5)

- 10 chỉ số dạng có/không chuyển "có" → "không" (W1, W2 ×3, W3 ×2, W4, W5 ×2, W7); ngoài ra Apache 2.4.49 → 2.4.62 và `ssl-enum-ciphers` least strength **F → A**; `mqtt-anon` `anonymous_allowed` true → false (`return_code` 0 → 5).
- **Số cổng open không đổi (5 → 5)**: bản vá làm dịch vụ an toàn hơn chứ không tắt dịch vụ, nên Ndiff không liệt kê cổng nào đóng lại (khác kỳ vọng ban đầu của kế hoạch). Ndiff thể hiện thay đổi qua phiên bản và kết quả NSE.
- **Cảnh báo còn lại sau khi vá:** `vulners` vẫn ra 188 dòng CVE, 132 CVE khác nhau (trước: 215 dòng, 164 CVE). Lý do: `vulners` chỉ dựa vào số phiên bản — OpenSSH 9.6p1 (đã vá backport, FP1), vsftpd 3.0.3, nginx 1.27.5 và chính Apache 2.4.62 đều còn CVE theo phiên bản. Việc vá cấu hình không làm giảm loại cảnh báo này; muốn giảm phải nâng phiên bản phần mềm.
- Ndiff 7.991 không chạy được trên Python 3.14 khi cổng có nhiều kết quả NSE; đã dùng `tools/ndiff_py3.py` (vá 2 lỗi trong bộ nhớ).
- Bản vá đầu tiên của SSH để sót `hmac-sha1` (có sẵn trong danh sách mặc định của OpenSSH 9.6) — chính Ndiff làm lộ ra. Bài học: vá "bỏ dòng thêm thuật toán yếu" chưa đủ, phải loại tường minh (`MACs -hmac-sha1*`).
