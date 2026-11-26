#!/usr/bin/env python3
"""Tổng hợp số liệu Chương 4 từ results/dap-an-ket-qua.csv và scans/tn5/{before,after}.xml.

    python3 tools/ch4_report.py
Ghi:
  results/ch4-summary.csv       7 cấu hình yếu × (phát hiện bởi, kết luận, dương tính giả)
  results/ch4-ty-le.csv         tỷ lệ phát hiện theo nhóm script và tổng (bất kỳ nhóm nào)
  results/ch4-before-after.csv  chỉ số trước/sau khi vá (TN5)
Mã thoát 1 nếu ch4-summary không đúng 7 dòng, mỗi dòng một kết luận hợp lệ (T14 bước 4).
"""
from __future__ import annotations

import csv
import re
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
VERDICTS = ("đúng", "sai", "bỏ_sót")          # kết luận mức W (ch4-summary)
OVERALL = "tong (bat ky nhom nao)"


def _w_rows(rows):
    return [r for r in rows if re.fullmatch(r"W\d+", r["ID"])]


def detection_rates(rows):
    """[(nhóm, số W đúng, số W một_phần, số W, % đúng)] theo thứ tự xuất hiện, cộng dòng tổng.

    Chỉ "đúng" được tính là phát hiện; "một_phần" đếm riêng (xem quy tắc chấm ở
    results/ch4-phan-tich.md). Dòng tổng: W đúng ở bất kỳ nhóm nào; một phần = W chỉ
    có một_phần mà không nhóm nào đúng.
    """
    w = _w_rows(rows)
    groups = list(dict.fromkeys(r["nhom"] for r in w))
    out = []
    for g in groups:
        ids = {r["ID"] for r in w if r["nhom"] == g}
        hit = {r["ID"] for r in w if r["nhom"] == g and r["ket_qua"] == "đúng"}
        part = {r["ID"] for r in w if r["nhom"] == g and r["ket_qua"] == "một_phần"}
        out.append((g, len(hit), len(part), len(ids), 100.0 * len(hit) / len(ids)))
    ids = {r["ID"] for r in w}
    hit = {r["ID"] for r in w if r["ket_qua"] == "đúng"}
    part = {r["ID"] for r in w if r["ket_qua"] == "một_phần"} - hit
    out.append((OVERALL, len(hit), len(part), len(ids), 100.0 * len(hit) / len(ids)))
    return out


def rate_table(rows):
    """Các dòng của ch4-ty-le.csv: detection_rates + cột ghi_chu.

    Nhóm có mẫu số nhỏ hơn tổng số W (vd. tu_viet chỉ chấm W5) được ghi chú để
    tỷ lệ 100% của nó không bị đặt ngang hàng với các nhóm x/7.
    """
    rates = detection_rates(rows)
    n_all = rates[-1][3]
    out = []
    for g, h, m, t, p in rates:
        note = "" if t == n_all else f"chỉ {t}/{n_all} W được chấm — không so sánh với các nhóm x/{n_all}"
        out.append((g, h, m, t, f"{p:.1f}", note))
    return out


def summarize(rows):
    """Một dòng cho mỗi W: đúng nếu có nhóm phát hiện đúng; sai nếu chỉ có kết quả sai; còn lại bỏ sót."""
    w = _w_rows(rows)
    out = []
    for wid in dict.fromkeys(r["ID"] for r in w):
        rs = [r for r in w if r["ID"] == wid]
        ok = [r for r in rs if r["ket_qua"] == "đúng"]
        verdict = "đúng" if ok else ("sai" if any(r["ket_qua"] == "sai" for r in rs) else "bỏ_sót")
        out.append({
            "ID": wid,
            "cau_hinh_yeu": rs[0]["cau_hinh_yeu"],
            "phat_hien_boi": "; ".join(f'{r["script"]} ({r["nhom"]})' for r in ok),
            "ket_luan": verdict,
            "duong_tinh_gia": "có" if any(r["duong_tinh_gia"] == "có" for r in rs) else "không",
            "ghi_chu": "" if ok else rs[-1].get("ghi_chu", ""),
        })
    return out


# ---- TN5: chỉ số trước/sau ---------------------------------------------------
def _scan(path):
    root = ET.parse(path).getroot()
    ports, scripts = {}, {}
    for p in root.iter("port"):
        key = (p.get("protocol"), int(p.get("portid")))
        st, sv = p.find("state"), p.find("service")
        ports[key] = (st.get("state") if st is not None else "",
                      dict(sv.attrib) if sv is not None else {})
        for s in p.iterfind("script"):
            scripts[(key, s.get("id"))] = s.get("output", "")
    elapsed = root.find("runstats/finished").get("elapsed")
    return ports, scripts, float(elapsed)


def _indicators(ports, scripts):
    s = lambda proto, port, sid: scripts.get(((proto, port), sid), "")  # noqa: E731
    least = re.search(r"least strength: (\w)", s("tcp", 443, "ssl-enum-ciphers"))
    snmp = ports.get(("udp", 161), ("", {}))[1]
    return [
        ("Cổng TCP open (7 cổng lab)", sum(1 for (pr, _), (st, _) in ports.items() if pr == "tcp" and st == "open")),
        ("W1 ftp-anon: cho đăng nhập ẩn danh", "Anonymous FTP login allowed" in s("tcp", 21, "ftp-anon")),
        ("W2 ssh-auth-methods: có password", "password" in s("tcp", 22, "ssh-auth-methods")),
        ("W2 ssh2-enum-algos: có *-cbc", "-cbc" in s("tcp", 22, "ssh2-enum-algos")),
        ("W2 ssh2-enum-algos: có hmac-sha1", "hmac-sha1" in s("tcp", 22, "ssh2-enum-algos")),
        ("W3 phiên bản Apache", ports.get(("tcp", 80), ("", {}))[1].get("version", "")),
        ("W3 http-enum: /files/ liệt kê thư mục", "directory listing" in s("tcp", 80, "http-enum")),
        ("W3 vulners: CVE-2021-41773", "CVE-2021-41773" in s("tcp", 80, "vulners")),
        ("W4 ssl-enum-ciphers: có TLSv1.0/1.1", bool(re.search(r"TLSv1\.[01]:", s("tcp", 443, "ssl-enum-ciphers")))),
        ("W4 ssl-enum-ciphers: least strength", least.group(1) if least else ""),
        ("W5 mqtt-anon (tự viết): anonymous_allowed", "anonymous_allowed: true" in s("tcp", 1883, "mqtt-anon")),
        ("W5 mqtt-subscribe: đọc được lab/sensor/temp", "lab/sensor/temp" in s("tcp", 1883, "mqtt-subscribe")),
        ("W6 trạng thái 6379/tcp", ports.get(("tcp", 6379), ("", {}))[0]),
        ("W7 -sV thấy community public", "public" in snmp.get("extrainfo", "")),
        # Mỗi dòng vulners chứa CVE hai lần (mã + URL) → đếm DÒNG có CVE, không đếm số lần xuất hiện.
        ("vulners: số dòng CVE (mọi cổng)",
         sum(1 for (k, sid), o in scripts.items() if sid == "vulners" for ln in o.splitlines() if "CVE-" in ln)),
        ("vulners: số CVE khác nhau (mọi cổng)",
         len({c for (k, sid), o in scripts.items() if sid == "vulners" for c in re.findall(r"CVE-\d+-\d+", o)})),
    ]


def before_after(before, after):
    pb, sb, tb = _scan(before)
    pa, sa, ta = _scan(after)
    rows = [(name, vb, va) for (name, vb), (_, va) in zip(_indicators(pb, sb), _indicators(pa, sa))]
    rows.append(("Thời gian quét (s)", tb, ta))
    fmt = lambda v: ("có" if v else "không") if isinstance(v, bool) else v  # noqa: E731
    return [(n, fmt(b), fmt(a)) for n, b, a in rows]


def _write(path, header, rows):
    with open(path, "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f, lineterminator="\n")
        w.writerow(header)
        w.writerows(rows)


def main() -> int:
    res = ROOT / "results"
    rows = list(csv.DictReader(open(res / "dap-an-ket-qua.csv", encoding="utf-8")))

    summary = summarize(rows)
    keys = ["ID", "cau_hinh_yeu", "phat_hien_boi", "ket_luan", "duong_tinh_gia", "ghi_chu"]
    _write(res / "ch4-summary.csv", keys, [[r[k] for k in keys] for r in summary])

    _write(res / "ch4-ty-le.csv", ["nhom", "so_W_dung", "so_W_mot_phan", "so_W", "ty_le_dung_phan_tram", "ghi_chu"],
           rate_table(rows))

    fp = [r for r in rows if r["duong_tinh_gia"] == "có"]
    print(f"dương tính giả đã xác minh: {len(fp)} ({', '.join(r['script'] for r in fp)})", file=sys.stderr)

    tn5 = ROOT / "scans" / "tn5"
    _write(res / "ch4-before-after.csv", ["chi_so", "truoc", "sau"],
           before_after(tn5 / "before.xml", tn5 / "after.xml"))

    ok = len(summary) == 7 and all(r["ket_luan"] in VERDICTS for r in summary)
    print(f"kiểm tra ch4-summary: {len(summary)} dòng, kết luận hợp lệ: {ok}", file=sys.stderr)
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
