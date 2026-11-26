#!/usr/bin/env python3
"""Chuyển kết quả XML của Nmap (-oX/-oA) sang CSV cho Chương 3–4.

    python3 tools/nmap_summary.py {ports|scripts|elapsed} FILE... > out.csv

Ghi CSV có header ra stdout. File lỗi (XML cụt, không đọc được) bị bỏ qua và
cảnh báo ra stderr; mã thoát 1 nếu có file bị bỏ qua.
Chỉ dùng thư viện chuẩn.
"""
from __future__ import annotations

import argparse
import csv
import sys
import xml.etree.ElementTree as ET
from dataclasses import astuple, dataclass, fields
from pathlib import Path


@dataclass
class PortRow:
    scan: str
    proto: str
    port: int
    state: str
    reason: str
    service: str
    version: str


@dataclass
class ScriptRow:
    scan: str
    proto: str
    port: int
    script_id: str
    output_first_line: str


def _load(path) -> tuple[str, ET.Element]:
    path = Path(path)
    try:
        root = ET.parse(path).getroot()
    except ET.ParseError as e:
        raise ValueError(f"incomplete XML: {path}") from e
    return path.stem, root


def _ports(root: ET.Element):
    for host in root.iter("host"):
        yield from host.iterfind("ports/port")


def parse_ports(path) -> list[PortRow]:
    scan, root = _load(path)
    rows = []
    for p in _ports(root):
        st = p.find("state")
        sv = p.find("service")
        sv_get = sv.get if sv is not None else (lambda _k, d="": d)
        rows.append(PortRow(
            scan=scan,
            proto=p.get("protocol", ""),
            port=int(p.get("portid")),
            state=st.get("state", "") if st is not None else "",
            reason=st.get("reason", "") if st is not None else "",
            service=sv_get("name", ""),
            version=f'{sv_get("product", "")} {sv_get("version", "")}'.strip(),
        ))
    return rows


def parse_scripts(path) -> list[ScriptRow]:
    """Chỉ các script gắn với cổng (không lấy hostscript/prescript)."""
    scan, root = _load(path)
    rows = []
    for p in _ports(root):
        for s in p.iterfind("script"):
            out = s.get("output", "").strip()
            rows.append(ScriptRow(scan, p.get("protocol", ""), int(p.get("portid")),
                                  s.get("id", ""), out.splitlines()[0] if out else ""))
    return rows


def elapsed(path) -> float | None:
    _, root = _load(path)
    fin = root.find("runstats/finished")
    if fin is None or fin.get("elapsed") is None:
        return None
    return float(fin.get("elapsed"))


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("kind", choices=["ports", "scripts", "elapsed"])
    ap.add_argument("files", nargs="+")
    a = ap.parse_args(argv)

    header = {"ports": [f.name for f in fields(PortRow)],
              "scripts": [f.name for f in fields(ScriptRow)],
              "elapsed": ["scan", "elapsed"]}[a.kind]
    w = csv.writer(sys.stdout, lineterminator="\n")
    w.writerow(header)
    bad = 0
    for f in a.files:
        try:
            if a.kind == "ports":
                w.writerows(astuple(r) for r in parse_ports(f))
            elif a.kind == "scripts":
                w.writerows(astuple(r) for r in parse_scripts(f))
            else:
                e = elapsed(f)
                w.writerow([Path(f).stem, "" if e is None else e])
        except (ValueError, OSError) as e:
            print(f"cảnh báo: bỏ qua {f}: {e}", file=sys.stderr)
            bad += 1
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
