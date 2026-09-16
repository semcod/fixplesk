"""Build wheels/sdist and both integration ZIPs. No network, install, or deployment."""
from __future__ import annotations

import hashlib
import os
import tomllib
from pathlib import Path
from zipfile import ZIP_DEFLATED, ZipFile, ZipInfo

ROOT = Path(__file__).resolve().parents[1]
VERSION = tomllib.loads((ROOT / "pyproject.toml").read_text())["project"]["version"]
INTEGRATION_VERSION = "0.3.0"
STAMP = (2026, 9, 16, 12, 0, 0)


def zipped(directory: Path, destination: Path, prefix: str = "") -> None:
    with ZipFile(destination, "w", compression=ZIP_DEFLATED, compresslevel=9) as archive:
        for path in sorted(directory.rglob("*")):
            if not path.is_file() or path.is_symlink() or "__pycache__" in path.parts:
                continue
            relative = path.relative_to(directory).as_posix()
            info = ZipInfo(prefix + relative, date_time=STAMP)
            info.compress_type = ZIP_DEFLATED
            info.external_attr = 0o100644 << 16
            archive.writestr(info, path.read_bytes())


def main() -> None:
    os.chdir(ROOT)
    os.environ.setdefault("SOURCE_DATE_EPOCH", "1789560000")
    from setuptools.build_meta import build_sdist, build_wheel
    destination = ROOT / "dist"
    destination.mkdir(exist_ok=True)
    # Direct PEP-517 backend works in a prepared offline build environment too.
    build_wheel(str(destination))
    build_sdist(str(destination))
    zipped(ROOT / "integrations/wordpress/fixplesk-agent",
           destination / f"fixplesk-agent-{INTEGRATION_VERSION}.zip", "fixplesk-agent/")
    zipped(ROOT / "integrations/plesk", destination / f"fixplesk-plesk-extension-{INTEGRATION_VERSION}.zip")
    artifacts = sorted(p for p in destination.iterdir() if p.suffix in {".whl", ".gz", ".zip"})
    checksums = "\n".join(f"{hashlib.sha256(p.read_bytes()).hexdigest()}  {p.name}" for p in artifacts) + "\n"
    (destination / "SHA256SUMS.txt").write_text(checksums, encoding="utf-8")
    print(checksums)


if __name__ == "__main__":
    main()
