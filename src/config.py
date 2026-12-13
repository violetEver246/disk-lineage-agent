from __future__ import annotations

import json
import os
import sys
from pathlib import Path
from typing import Any


def get_app_root() -> Path:
    """开发模式返回项目根目录；PyInstaller 打包为 exe 后返回 exe 所在目录（数据便携跟随）。"""
    if getattr(sys, "frozen", False):
        return Path(sys.executable).resolve().parent
    return Path(__file__).resolve().parent.parent


def get_resource_root() -> Path:
    """静态前端资源的读取根目录（兼容 PyInstaller _MEIPASS 临时解压目录）。"""
    if getattr(sys, "frozen", False) and hasattr(sys, "_MEIPASS"):
        return Path(getattr(sys, "_MEIPASS"))
    return Path(__file__).resolve().parent.parent


APP_VERSION = "0.2.0"
PROJECT_ROOT = get_app_root()
RESOURCE_ROOT = get_resource_root()
CONFIG_PATH = PROJECT_ROOT / "config.json"
DATA_DIR = PROJECT_ROOT / "data"
DB_PATH = DATA_DIR / "lineage.db"
REPORTS_DIR = PROJECT_ROOT / "reports"


def is_self_protected_path(path: str | Path) -> bool:
    """保护 DiskLineageAgent 自身可执行文件与数据库目录，防止用户在扫描结果中误删正在运行的工具本身。"""
    if not path:
        return False
    p = Path(path)
    low_name = p.name.lower()
    if low_name in {"disklineageagent.exe", "lineage.db", "lineage.db-wal", "lineage.db-shm"}:
        return True
    try:
        resolved = p.resolve()
    except OSError:
        return False
    if getattr(sys, "frozen", False):
        try:
            if resolved == Path(sys.executable).resolve():
                return True
        except OSError:
            pass
    try:
        data_res = DATA_DIR.resolve()
        if resolved == data_res or data_res in resolved.parents:
            return True
    except OSError:
        pass
    return False


DEFAULT_CONFIG: dict[str, Any] = {
    "watch": {
        "directories": [],
        "workspace_directories": [],
        "poll_interval_seconds": 2.0,
        "registry_poll_interval_seconds": 15.0,
        "debounce_seconds": 5.0,
        "min_large_file_mb": 100,
        "trigger_extensions": [
            ".exe",
            ".msi",
            ".msix",
            ".zip",
            ".7z",
            ".rar",
            ".iso",
            ".whl",
            ".gguf",
            ".safetensors",
            ".ckpt",
            ".tar",
            ".gz",
        ],
        "ignore_extensions": [
            ".crdownload",
            ".part",
            ".tmp",
            ".temp",
            ".download",
            ".opdownload",
            ".lnk",
            ".ini",
        ],
        "desktop_notify": True,
    },
    "scan": {
        "top_n_dirs": 60,
        "min_dir_size_mb": 50,
        "max_depth_per_drive": 3,
        "inspect_user_cache_depth": 2,
    },
    "web": {
        "host": "127.0.0.1",
        "port": 8765,
    },
    "llm": {
        "enabled": False,
        "auto_download": False,
        "api_base": "https://dashscope.aliyuncs.com/compatible-mode/v1",
        "api_key_env": "DASHSCOPE_API_KEY",
        "model": "qwen-plus",
        "timeout_seconds": 30,
    },
}


def default_download_dirs() -> list[str]:
    user_profile = Path(os.environ.get("USERPROFILE", Path.home()))
    candidates = [user_profile / "Downloads"]
    return [str(p) for p in candidates if p.exists()]


def default_workspace_dirs() -> list[str]:
    user_profile = Path(os.environ.get("USERPROFILE", Path.home()))
    candidates = [user_profile / "Desktop", user_profile / "Documents"]
    return [str(p) for p in candidates if p.exists()]


def load_config() -> dict[str, Any]:
    if not CONFIG_PATH.exists():
        CONFIG_PATH.write_text(
            json.dumps(DEFAULT_CONFIG, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
        )
    with CONFIG_PATH.open("r", encoding="utf-8") as f:
        cfg = json.load(f)

    watch_cfg = cfg.setdefault("watch", {})
    if not watch_cfg.get("directories"):
        watch_cfg["directories"] = default_download_dirs()
    if not watch_cfg.get("workspace_directories"):
        watch_cfg["workspace_directories"] = default_workspace_dirs()

    DATA_DIR.mkdir(parents=True, exist_ok=True)
    REPORTS_DIR.mkdir(parents=True, exist_ok=True)
    return cfg
