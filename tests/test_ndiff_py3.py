import pytest

import ndiff_py3


def test_pattern_mismatch_exits_2_not_1(tmp_path, monkeypatch, capsys):
    # Mã 1 của Ndiff nghĩa là "hai lần quét khác nhau" → lỗi vá phải trả 2 (lỗi).
    fake = tmp_path / "ndiff.py"
    fake.write_text("def main():\n    return 0\n", encoding="utf-8")
    monkeypatch.setattr(ndiff_py3, "NDIFF", str(fake))
    with pytest.raises(SystemExit) as e:
        ndiff_py3.load_patched()
    assert e.value.code == 2
    assert "mẫu vá xuất hiện 0 lần" in capsys.readouterr().err
