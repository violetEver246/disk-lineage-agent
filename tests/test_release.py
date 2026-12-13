import json
import re
import tomllib
import unittest
from pathlib import Path
from xml.etree import ElementTree

from src.config import APP_VERSION

ROOT = Path(__file__).resolve().parents[1]


class Release(unittest.TestCase):
    def test_version(self):
        meta = tomllib.loads((ROOT / "pyproject.toml").read_text("utf8"))
        lock = tomllib.loads((ROOT / "uv.lock").read_text("utf8"))
        self.assertEqual(APP_VERSION, meta["project"]["version"])
        self.assertEqual(APP_VERSION, lock["package"][0]["version"])
        self.assertTrue((ROOT / "docs/releases" / f"v{APP_VERSION}.md").is_file())

    def test_readme_links(self):
        for lang in ["README.md", "README.zh-CN.md"]:
            doc = (ROOT / lang).read_text("utf8")
            self.assertIn("releases/latest/download/DiskLineageAgent-Windows-x64.zip", doc)
            for link in re.findall(r"\]\(([^)]+)\)", doc):
                if "?template=" in link:
                    self.assertTrue((ROOT / ".github/ISSUE_TEMPLATE" / link.split("?template=")[1]).is_file())
                if not link.startswith("https://"):
                    self.assertTrue((ROOT / link).is_file())
                    if link.endswith(".svg"):
                        ElementTree.parse(ROOT / link)

    def test_public_defaults(self):
        config = json.loads((ROOT / "config.example.json").read_text("utf8"))
        self.assertFalse(config["llm"]["enabled"])
        self.assertFalse(config["llm"]["auto_download"])
        self.assertNotIn("api_key", config["llm"])
        self.assertEqual(config["web"]["host"], "127.0.0.1")
