"""Test cho tools/ch4_report.py (T14): tổng hợp số liệu Chương 4."""
import pytest

from ch4_report import detection_rates, rate_table, summarize

ROWS = [  # rút gọn từ dap-an-ket-qua.csv
    {"ID": "W1", "cau_hinh_yeu": "FTP", "script": "ftp-anon", "nhom": "default", "ket_qua": "đúng", "duong_tinh_gia": "không"},
    {"ID": "W1", "cau_hinh_yeu": "FTP", "script": "(không có)", "nhom": "vuln", "ket_qua": "bỏ_sót", "duong_tinh_gia": "không"},
    {"ID": "W2", "cau_hinh_yeu": "SSH", "script": "(không có)", "nhom": "default", "ket_qua": "bỏ_sót", "duong_tinh_gia": "không"},
    {"ID": "W2", "cau_hinh_yeu": "SSH", "script": "ssh-auth-methods", "nhom": "vuln", "ket_qua": "bỏ_sót", "duong_tinh_gia": "không"},
    {"ID": "FP1", "cau_hinh_yeu": "(không có)", "script": "vulners", "nhom": "safe;vuln", "ket_qua": "sai", "duong_tinh_gia": "có"},
    {"ID": "X2", "cau_hinh_yeu": "(ngoài)", "script": "vulners", "nhom": "vuln", "ket_qua": "chưa_xác_minh", "duong_tinh_gia": "không"},
]


def test_rate_per_group_counts_only_w_rows():
    r = {g: (hit, total) for g, hit, _, total, _ in detection_rates(ROWS)}
    assert r["default"] == (1, 2)
    assert r["vuln"] == (0, 2)


def test_rate_overall_any_group():
    r = {g: (hit, total) for g, hit, _, total, _ in detection_rates(ROWS)}
    assert r["tong (bat ky nhom nao)"] == (1, 2)   # W1 thấy ở default; W2 không nhóm nào


def test_rate_percent():
    r = {g: pct for g, _, _, _, pct in detection_rates(ROWS)}
    assert r["default"] == pytest.approx(50.0)


def test_summary_one_row_per_w_with_single_verdict():
    s = summarize(ROWS)
    assert [x["ID"] for x in s] == ["W1", "W2"]
    assert [x["ket_luan"] for x in s] == ["đúng", "bỏ_sót"]
    assert s[0]["phat_hien_boi"] == "ftp-anon (default)"


def test_summary_counts_false_positives_separately():
    s = summarize(ROWS)
    assert all(x["duong_tinh_gia"] == "không" for x in s)


# ---- bản sửa sau review: một_phần và đếm vulners ---------------------------
from pathlib import Path  # noqa: E402

from ch4_report import before_after  # noqa: E402

FIX = Path(__file__).parent / "fixtures"
PARTIAL = ROWS + [
    {"ID": "W3", "cau_hinh_yeu": "Apache", "script": "vulners", "nhom": "default", "ket_qua": "một_phần", "duong_tinh_gia": "không"},
]


def test_partial_not_counted_as_hit():
    r = {g: (hit, part, total) for g, hit, part, total, _ in detection_rates(PARTIAL)}
    assert r["default"] == (1, 1, 3)        # W1 đúng, W3 một phần, W2 bỏ sót


def test_partial_alone_summarized_as_missed():
    s = {x["ID"]: x["ket_luan"] for x in summarize(PARTIAL)}
    assert s["W3"] == "bỏ_sót"              # chỉ một phần ở mọi nhóm → chưa phát hiện đầy đủ


def test_vulners_counts_lines_not_occurrences():
    rows = {name: (b, a) for name, b, a in before_after(FIX / "tn5-before.xml", FIX / "tn5-after.xml")}
    assert rows["vulners: số dòng CVE (mọi cổng)"] == (3, 1)


def test_before_after_flags_and_version():
    rows = {name: (b, a) for name, b, a in before_after(FIX / "tn5-before.xml", FIX / "tn5-after.xml")}
    assert rows["W1 ftp-anon: cho đăng nhập ẩn danh"] == ("có", "không")
    assert rows["W3 phiên bản Apache"] == ("2.4.49", "2.4.62")
    assert rows["W3 vulners: CVE-2021-41773"] == ("có", "không")


def test_rate_table_flags_groups_with_smaller_denominator():
    rows = ROWS + [{"ID": "W1", "cau_hinh_yeu": "FTP", "script": "x.nse", "nhom": "tu_viet",
                    "ket_qua": "đúng", "duong_tinh_gia": "không"}]
    t = {r[0]: r for r in rate_table(rows)}
    assert t["tu_viet"][5].startswith("chỉ 1/2 W")   # 1/1 = 100% không so được với x/2
    assert t["default"][5] == ""
    assert t["tong (bat ky nhom nao)"][5] == ""
