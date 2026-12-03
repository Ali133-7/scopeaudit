"""Install pinned native scanners into the application's .tools (Ubuntu x86-64)."""
import hashlib
import os
import shutil
import tempfile
import urllib.request
import zipfile
from pathlib import Path

DEST = Path(__file__).resolve().parents[1] / ".tools"
WHEEL = "https://files.pythonhosted.org/packages/ba/0f/f8a047fb8275dd924b490dddfff2905fcd42881a46a707efebe0e762f1ef/semgrep-1.187.0-cp310.cp311.cp312.cp313.cp314.py310.py311.py312.py313.py314-none-manylinux_2_34_x86_64.whl"
OSV = "https://github.com/google/osv-scanner/releases/download/v2.7.1/osv-scanner_linux_amd64"


def download(url, path, expected):
    urllib.request.urlretrieve(url, path)
    with path.open("rb") as fp:
        if hashlib.file_digest(fp, "sha256").hexdigest() != expected:
            raise ValueError("Scanner download failed checksum validation.")


def main():
    DEST.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=DEST) as tmp:
        folder = Path(tmp)
        download(WHEEL, folder / "wheel", "ad160ed527bd153b96616814366a6d17f451d37babf75df6705327aede0cc8bd")
        download(OSV, folder / "osv-scanner", "fb7dab19a8bd9bbe5c3189f09d4b7ee1820c9553a23bac202648a56efd2f6ee8")
        with zipfile.ZipFile(folder / "wheel") as z:
            for member in z.namelist():
                if member.endswith("/bin/semgrep-core") or "/bin/libs/" in member and not member.endswith("/"):
                    with z.open(member) as src, (folder / Path(member).name).open("wb") as dst:
                        shutil.copyfileobj(src, dst)
        for f in folder.iterdir():
            if f.name != "wheel":
                f.chmod(0o755 if f.name in {"semgrep-core", "osv-scanner"} else 0o644)
                os.replace(f, DEST / f.name)


if __name__ == "__main__":
    main()
