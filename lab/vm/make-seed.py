#!/usr/bin/env python3
"""Tạo ISO NoCloud (nhãn "cidata") cho cloud-init từ user-data, meta-data, network-config.

    python3 lab/vm/make-seed.py OUT.iso USER_DATA META_DATA NETWORK_CONFIG
Cần pycdlib (pip install pycdlib).
"""
import io
import sys

import pycdlib


def main(out, user_data, meta_data, network_config):
    iso = pycdlib.PyCdlib()
    iso.new(interchange_level=3, joliet=3, rock_ridge="1.09", vol_ident="cidata")
    for i, (src, name) in enumerate([(user_data, "user-data"),
                                     (meta_data, "meta-data"),
                                     (network_config, "network-config")]):
        data = open(src, "rb").read()
        iso.add_fp(io.BytesIO(data), len(data), f"/F{i}.;1",
                   rr_name=name, joliet_path=f"/{name}")
    iso.write(out)
    iso.close()


if __name__ == "__main__":
    if len(sys.argv) != 5:
        sys.exit(__doc__)
    main(*sys.argv[1:])
