"""Smoke-test the newly built Windows ZIP inside a disposable folder."""

import hashlib
import json
import re
import socket
import subprocess
import tempfile
import time
import zipfile
from pathlib import Path
from urllib.request import Request, urlopen

from package_release import NAME, ROOT, VERSION


def run():
    for platform in ("Windows-x64", "source"):
        path = ROOT / f"{NAME}-{platform}.zip"
        assert (
            hashlib.sha256(path.read_bytes()).hexdigest()
            == path.with_suffix(".zip.sha256").read_text().split()[0]
        )
        with zipfile.ZipFile(path) as z:
            assert not any(
                n.startswith(("data/", "reports/", "release_pkg/")) or n.endswith(("config.json", ".db"))
                for n in z.namelist()
            )
    with tempfile.TemporaryDirectory() as tmp:
        with zipfile.ZipFile(ROOT / f"{NAME}-Windows-x64.zip") as z:
            z.extractall(tmp)
        exe = Path(tmp) / "DiskLineageAgent.exe"
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            port = sock.getsockname()[1]
        base = f"http://127.0.0.1:{port}"
        proc = subprocess.Popen(
            [str(exe), "web", "--no-browser", "--port", str(port)],
            cwd=tmp,
            stdout=subprocess.DEVNULL,
            creationflags=subprocess.CREATE_NO_WINDOW,
        )
        try:
            for _ in range(150):
                if proc.poll() is not None:
                    raise RuntimeError("Application exited during startup")
                try:
                    with urlopen(base + "/api/ping", timeout=0.5) as response:
                        assert json.load(response)["version"] == VERSION
                    break
                except OSError:
                    time.sleep(0.1)
            else:
                raise RuntimeError("Startup timeout")
            html = urlopen(base, timeout=5).read().decode()
            token = re.search(r'"X-DLA-Session":"([^"]+)"', html)[1]
            assert "软件占用地图" in html and "growthTitle" in html
            for endpoint in (
                "overview",
                "software",
                "events",
                "paths",
                "watcher/status",
                "scan/status",
                "settings/llm",
            ):
                with urlopen(f"{base}/api/{endpoint}", timeout=5) as response:
                    assert isinstance(json.load(response), dict)
            req = Request(base + "/api/shutdown", data=b"{}", headers={"X-DLA-Session": token})
            assert json.load(urlopen(req, timeout=5))["ok"]
            assert proc.wait(timeout=10) == 0
            print("Verified release integrity, version, UI, APIs and graceful shutdown.")
        finally:
            if proc.poll() is None:
                proc.terminate()
                proc.wait(timeout=5)


if __name__ == "__main__":
    run()
