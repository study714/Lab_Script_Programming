"""Test cho tools/nmap_summary.py (T7): XML của Nmap -> CSV cho Chương 3–4."""
import subprocess
import sys
from pathlib import Path

import pytest

from nmap_summary import elapsed, parse_ports, parse_scripts

FIX = Path(__file__).parent / "fixtures"
SAMPLE = FIX / "sample.xml"
DOWN = FIX / "host-down.xml"
TRUNC = FIX / "truncated.xml"
TOOL = Path(__file__).parent.parent / "tools" / "nmap_summary.py"


def port(rows, n):
    return next(r for r in rows if r.port == n)


def test_open_port():
    r = port(parse_ports(SAMPLE), 21)
    assert (r.proto, r.state, r.reason, r.service, r.version) == (
        "tcp", "open", "syn-ack", "ftp", "vsftpd 3.0.3")


def test_filtered():
    r = port(parse_ports(SAMPLE), 6379)
    assert r.state == "filtered"
    assert r.version == ""


def test_scan_name():
    assert parse_ports(SAMPLE)[0].scan == "sample"


def test_script_line():
    (s,) = parse_scripts(SAMPLE)
    assert (s.port, s.script_id) == (21, "ftp-anon")
    assert s.output_first_line == "Anonymous FTP login allowed (FTP code 230)"


def test_elapsed():
    assert elapsed(SAMPLE) == 12.34


def test_host_down():
    assert parse_ports(DOWN) == []
    assert elapsed(DOWN) == 3.01


def test_truncated():
    with pytest.raises(ValueError, match="incomplete XML"):
        parse_ports(TRUNC)


def run_cli(*args):
    return subprocess.run([sys.executable, str(TOOL), *args],
                          capture_output=True, text=True)


def test_cli_ports():
    p = run_cli("ports", str(SAMPLE))
    lines = p.stdout.splitlines()
    assert lines[0] == "scan,proto,port,state,reason,service,version"
    assert "sample,tcp,21,open,syn-ack,ftp,vsftpd 3.0.3" in lines


def test_cli_skips_bad():
    p = run_cli("ports", str(TRUNC), str(SAMPLE))
    assert "truncated.xml" in p.stderr
    assert "sample,tcp,21,open,syn-ack,ftp,vsftpd 3.0.3" in p.stdout.splitlines()
