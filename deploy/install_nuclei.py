"""Install the pinned optional Nuclei binary for offline header review on Ubuntu x86-64."""
import os
import shutil
import tempfile
import zipfile
from pathlib import Path

from install_tools import DEST, download

VERSION = "3.11.1"
URL = f"https://github.com/projectdiscovery/nuclei/releases/download/v{VERSION}/nuclei_{VERSION}_linux_amd64.zip"
SHA256 = "ea63d4ae232808cd7c6bc00d0142428e231fab59dae01042246097d195835ab6"


def main():
    DEST.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=DEST) as tmp:
        folder = Path(tmp)
        archive = folder / "release.zip"
        download(URL, archive, SHA256)
        binary = folder / "nuclei"
        with zipfile.ZipFile(archive) as release, release.open("nuclei") as src, binary.open("wb") as dst:
            shutil.copyfileobj(src, dst)
        binary.chmod(0o755)
        os.replace(binary, DEST / "nuclei")


if __name__ == "__main__":
    main()
