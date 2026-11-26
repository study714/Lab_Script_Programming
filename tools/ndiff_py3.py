#!/usr/bin/env python3
"""Chạy Ndiff của Nmap với hai bản vá Python 3 (không sửa file hệ thống).

    python3 tools/ndiff_py3.py before.xml after.xml > ndiff.txt

Ndiff 7.991 (Kali 2026.3, Python 3.14) crash khi cổng có từ hai kết quả NSE:
  1. "TypeError: '<' not supported between instances of 'ScriptResult'"
     — ScriptResult có __eq__ nhưng thiếu __lt__ để .sort().
  2. "TypeError: '>' not supported between instances of 'list' and 'int'"
     — PortDiff.append_to_port_table so sánh list với 0 (kiểu Python 2).
Wrapper đọc mã nguồn ndiff.py, áp các thay thế bên dưới (mỗi mẫu phải xuất hiện
đúng 1 lần, nếu không thì dừng — tránh vá nhầm phiên bản khác), rồi chạy main().
Mã thoát giữ quy ước của Ndiff: 0 = giống nhau, 1 = khác nhau, 2 = lỗi.
"""
import sys
import types

NDIFF = "/usr/lib/python3/dist-packages/ndiff.py"
PATCHES = [
    ("            if verbose or self.script_result_diffs > 0:",
     "            if verbose or len(self.script_result_diffs) > 0:"),
    ("class ScriptResult(object):\n",
     "class ScriptResult(object):\n"
     "    def __lt__(self, other):\n"
     "        return (self.id, self.output) < (other.id, other.output)\n\n"),
]


def load_patched():
    src = open(NDIFF, encoding="utf-8").read()
    for old, new in PATCHES:
        n = src.count(old)
        if n != 1:
            # Mã 2 (lỗi), không phải 1 — mã 1 của Ndiff nghĩa là "hai lần quét khác nhau".
            print(f"ndiff_py3: mẫu vá xuất hiện {n} lần (cần 1): {old.strip()[:60]}", file=sys.stderr)
            sys.exit(2)
        src = src.replace(old, new)
    mod = types.ModuleType("ndiff")
    mod.__file__ = NDIFF
    sys.modules["ndiff"] = mod
    exec(compile(src, NDIFF, "exec"), mod.__dict__)
    return mod


if __name__ == "__main__":
    ndiff = load_patched()
    sys.argv[0] = "ndiff"
    sys.exit(ndiff.main())
