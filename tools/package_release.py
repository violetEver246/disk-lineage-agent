"""Package from allowlists. Never archive the running application's data directory."""

import hashlib
import tomllib
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
VERSION = tomllib.loads((ROOT / "pyproject.toml").read_text("utf8"))["project"]["version"]
NAME = f"DiskLineageAgent-{VERSION}"


def archive(suffix, files):
    path = ROOT / f"{NAME}-{suffix}.zip"
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as z:
        for file in files:
            z.write(ROOT / file, Path(file).name if file.endswith(".exe") else file)
    with zipfile.ZipFile(path) as z:
        if z.testzip() is not None:
            raise RuntimeError("ZIP verification failed")
    digest = hashlib.sha256(path.read_bytes()).hexdigest()
    path.with_suffix(".zip.sha256").write_text(f"{digest}  {path.name}\n", encoding="ascii")
    print(f"{path.name}  {digest}")


if __name__ == "__main__":
    common = [
        "README.md",
        "README.zh-CN.md",
        "LICENSE",
        "config.example.json",
        "CHANGELOG.md",
        f"docs/releases/v{VERSION}.md",
        "docs/images/overview-zh.svg",
        "docs/images/overview-en.svg",
    ]
    archive("Windows-x64", [f"dist/{VERSION}/DiskLineageAgent.exe", *common])
    source = [
        p.relative_to(ROOT).as_posix()
        for folder in ["src", "tests", "tools"]
        for p in sorted((ROOT / folder).rglob("*.py"))
    ]
    archive(
        "source",
        [
            *common,
            *source,
            "src/static/index.html",
            "build_exe.ps1",
            "uv.lock",
            "main.py",
            "pyproject.toml",
            ".gitignore",
            ".github/workflows/release.yml",
            ".github/FUNDING.yml",
            ".github/ISSUE_TEMPLATE/config.yml",
            ".github/ISSUE_TEMPLATE/01-bug.yml",
            ".github/ISSUE_TEMPLATE/02-feedback.yml",
            ".github/ISSUE_TEMPLATE/03-feature.yml",
        ],
    )
