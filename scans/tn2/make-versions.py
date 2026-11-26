#!/usr/bin/env python3
"""Lập results/tn2-versions.csv: so phiên bản Nmap -sV (intensity 0/7/9) với answer-key.md.

Kết luận theo mức 7 (mặc định):
  đúng       — chuỗi phát hiện chứa đúng tên sản phẩm VÀ số phiên bản thật
  một_phần   — chỉ đúng tên sản phẩm
  không      — có cổng nhưng không ra sản phẩm
  bỏ_sót     — cổng filtered, -sV không chạy được
Chuỗi phát hiện = service + version, vì Nmap có lúc ghi phiên bản vào tên dịch vụ (MQTT).
"""
import csv
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from nmap_summary import elapsed, parse_ports  # noqa: E402

# ID → (proto, port, tên sản phẩm, số phiên bản thật)  — theo lab/answer-key.md
KEY = {
    "W1": ("tcp", 21, "vsftpd", "3.0.3"),
    "W2": ("tcp", 22, "OpenSSH", "9.6p1"),
    "W3": ("tcp", 80, "Apache httpd", "2.4.49"),
    "W4": ("tcp", 443, "nginx", "1.27.5"),
    "W5": ("tcp", 1883, "mosquitto", "2.0.23"),
    "W6": ("tcp", 6379, "redis", "7.2.17"),
    "W7": ("udp", 161, "net-snmp", "5.9.4"),
}
TN2 = ROOT / "scans" / "tn2"


def detected(rows, proto, port):
    r = next((r for r in rows if (r.proto, r.port) == (proto, port)), None)
    if r is None:
        return None, ""
    return r.state, f"{r.service} {r.version}".strip()


def verdict(state, text, product, version):
    if state is None or state != "open":
        return "bỏ_sót"
    low = text.lower()
    if product.lower() in low and version in low:
        return "đúng"
    if product.lower() in low:
        return "một_phần"
    return "không"


def main():
    scans = {i: parse_ports(TN2 / f"t2-sV{i}.xml") for i in (0, 7, 9)}
    udp = parse_ports(TN2 / "t2-sUV.xml")
    out = csv.writer(sys.stdout, lineterminator="\n")
    out.writerow(["ID", "phien_ban_that", "sV0", "sV7", "sV9", "ket_luan_sV7"])
    ok = 0
    for wid, (proto, port, product, version) in KEY.items():
        cols = []
        for i in (0, 7, 9):
            if proto == "udp" and i != 7:      # UDP 161 chỉ quét một lần, ở mức mặc định
                cols.append(("—", "—"))
                continue
            cols.append(detected(udp if proto == "udp" else scans[i], proto, port))
        v = verdict(*cols[1], product, version)
        ok += v == "đúng"
        # Cổng không open: ghi trạng thái, vì tên dịch vụ lúc đó chỉ tra từ bảng cổng.
        cells = [c[1] if c[0] in ("open", "—") else c[0] for c in cols]
        out.writerow([wid, f"{product} {version}"] + cells + [v])
    t = {i: elapsed(TN2 / f"t2-sV{i}.xml") for i in (0, 7, 9)}
    print(f"# đúng {ok}/7 ở mức 7; thời gian sV0={t[0]}s sV7={t[7]}s sV9={t[9]}s", file=sys.stderr)


if __name__ == "__main__":
    main()
