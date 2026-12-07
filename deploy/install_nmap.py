#!/usr/bin/env python3
"""Install separately licensed, pinned Ubuntu Nmap packages into .tools/nmap."""
import hashlib
import os
import subprocess
import tempfile
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DEST = ROOT / ".tools" / "nmap"
BASE = "https://archive.ubuntu.com/ubuntu/"
# Ubuntu 24.04 amd64 package metadata, reviewed 2026-12-03. Not part of release archive.
PACKAGES = [
    ("pool/main/libp/libpcap/libpcap0.8t64_1.10.4-4.1ubuntu3.2_amd64.deb",
     "c32a0c195100875512e643494f413048e38bbc621b22ca66a0339443ee22fe8c"),
    ("pool/main/r/rdma-core/libibverbs1_50.0-2ubuntu0.2_amd64.deb",
     "8489558105ee1d1c65ae6e0f1bac0e9b15f314a68f106ee9a63c89821242bd8e"),
    ("pool/main/libn/libnl3/libnl-3-200_3.7.0-0.3build1.1_amd64.deb",
     "15b3f61db753dc3db6f62f4259f8b822299343e500886776486612a13a2ed247"),
    ("pool/main/libn/libnl3/libnl-route-3-200_3.7.0-0.3build1.1_amd64.deb",
     "c9dbd29cb7fdcf1a0587726cbc5432a7d3e81242108dfcfa2dd6716c44c74d4d"),
    ("pool/universe/n/nmap/nmap_7.94+git20230807.3be01efb1+dfsg-3build2_amd64.deb",
     "0ac014b6236e98cc004982ef288e32d3e3bdce6122cbdac55bb530ec8907f666"),
    ("pool/universe/n/nmap/nmap-common_7.94+git20230807.3be01efb1+dfsg-3build2_all.deb",
     "127919785faa2889d60075503fcbd747092795d4ab173f35d6c388f56a77be1c"),
    ("pool/universe/libl/liblinear/liblinear4_2.3.0+dfsg-5build1_amd64.deb",
     "a4cc2c6e1f8ceefc1ea85a52b1481e6c01f4d32dcef5d2e5bcb42ac0587cbf6f"),
    ("pool/main/l/lua5.4/liblua5.4-0_5.4.6-3build2_amd64.deb",
     "6a520259e5b06e86191a25af6d448387cdd2b3d291a0aa956ce272e84d071260"),
    ("pool/main/libs/libssh2/libssh2-1t64_1.11.0-4.1ubuntu0.24.04.4_amd64.deb",
     "c3008467513498b6db729b142ea01d766379797e67f9b9348c131d132678253c"),
    ("pool/main/l/lapack/libblas3_3.12.0-3build1.1_amd64.deb",
     "1b0ef0ad0893ff77bf7d5ab75723771788e16137ea1efde557dbac7b7b83a758"),
]


def main():
    if DEST.exists():
        raise SystemExit("Local Nmap tool directory already exists; inspect it before replacement.")
    DEST.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=DEST.parent) as folder:
        temp = Path(folder)
        stage = temp / "root"
        stage.mkdir()
        for url_path, expected in PACKAGES:
            name = url_path.rsplit("/", 1)[-1]
            with urllib.request.urlopen(BASE + url_path, timeout=30) as response:
                data = response.read(8 * 1024 * 1024 + 1)
            if len(data) > 8 * 1024 * 1024 or hashlib.sha256(data).hexdigest() != expected:
                raise SystemExit("Pinned Ubuntu package hash mismatch: " + name)
            archive = temp / name
            archive.write_bytes(data)
            subprocess.run(["dpkg-deb", "-x", str(archive), str(stage)],
                           check=True, timeout=30, stdout=subprocess.DEVNULL)
        os.replace(stage, DEST)
    print("Pinned Nmap tool set installed at", DEST)
    print("Nmap is separately licensed under NPSL; review upstream terms before distribution.")


if __name__ == "__main__":
    main()
