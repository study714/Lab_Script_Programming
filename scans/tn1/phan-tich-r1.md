# TN1 — Phân tích R1: FIN/NULL/Xmas và ACK khi ufw bật

Số liệu: `t1-sF-on`, `t1-sN-on`, `t1-sX-on`, `t1-sA-on` so với các file `-off` tương ứng.
Trên Ubuntu: `net.netfilter.nf_conntrack_tcp_loose = 1`; ufw có
`-A ufw-before-input -m conntrack --ctstate INVALID -j DROP`.

- **FIN/NULL/Xmas:** khi ufw tắt, cổng 8888 (không có dịch vụ) trả RST nên là `closed`, còn các cổng có dịch vụ im lặng → `open|filtered`, đúng RFC 793. Khi ufw bật, **cả 7 cổng** đều `open|filtered`, kể cả 8888: một gói FIN, NULL hay Xmas không mở đầu được kết nối nên conntrack xếp vào `INVALID` và ufw loại bỏ trước khi tới luật cho phép theo cổng. Vì vậy ba kỹ thuật này không phân biệt được cổng đóng với cổng bị lọc sau một tường lửa có trạng thái.
- **ACK (`-sA`):** khi ufw bật, 5 cổng được phép vẫn `unfiltered` (nhận RST), chỉ 6379 và 8888 là `filtered`. Với `nf_conntrack_tcp_loose = 1`, conntrack chấp nhận gói ACK lẻ như phần giữa của một kết nối có sẵn (trạng thái `NEW`, không phải `INVALID`), nên gói đi tiếp tới luật `ALLOW` theo cổng và nhân Linux trả RST. Do đó trên lab này, `-sA` lập được đúng bản đồ luật ufw (cổng nào được cho phép, cổng nào bị chặn), trái với nhận định thường gặp rằng tường lửa có trạng thái luôn làm `-sA` ra `filtered` cho mọi cổng.
- Kết quả được ghi đúng như quan sát, không điều chỉnh cho khớp sách.
