#!/usr/bin/env python3
"""Lập results/tn4-timing.csv từ scans/tn4/t4-{p7,p2,1000}-*.xml.

Cột: bo (p7 | p2 | 1000), muc (T0..T5 | minrate), thoi_gian_s, so_cong_open, so_cong_quet.
"""
import csv
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from nmap_summary import elapsed, parse_ports  # noqa: E402

PAT = re.compile(r"t4-(p7|p2|1000)-(T[0-5]|minrate)$")
SO_CONG = {"p7": 7, "p2": 2, "1000": 1000}


def main():
    rows = []
    for f in sorted((ROOT / "scans" / "tn4").glob("t4-*.xml")):
        m = PAT.match(f.stem)
        if not m:
            continue
        bo, muc = m.groups()
        try:
            ports = parse_ports(f)
            t = elapsed(f)
        except ValueError as e:              # XML cụt (vd. lần quét đang chạy)
            print(f"bỏ qua {f.name}: {e}", file=sys.stderr)
            continue
        rows.append([bo, muc, t, sum(p.state == "open" for p in ports), SO_CONG[bo]])
    order = {"p2": 0, "p7": 1, "1000": 2}
    rows.sort(key=lambda r: (order[r[0]], r[1]))
    w = csv.writer(sys.stdout, lineterminator="\n")
    w.writerow(["bo", "muc", "thoi_gian_s", "so_cong_open", "so_cong_quet"])
    w.writerows(rows)


if __name__ == "__main__":
    main()
