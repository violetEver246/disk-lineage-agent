"""Shared conservative classification for scanned and newly observed files."""

from pathlib import Path
from urllib.parse import urlsplit

INSTALLER_EXTS = {
    ".exe",
    ".msi",
    ".msix",
    ".zip",
    ".7z",
    ".rar",
    ".iso",
    ".img",
    ".tar",
    ".gz",
    ".gguf",
    ".safetensors",
    ".ckpt",
}
CACHE_NAMES = {
    "cache",
    "caches",
    "cacheddata",
    "gpucache",
    "code cache",
    "dxcache",
    "glcache",
    "shadercache",
    "_cacache",
    "npm-cache",
    "pip-cache",
    "__pycache__",
}
VERSION_ROOTS = {".jdks", "jdks", "jdk", "java", "nvm", ".nvm", "sdk", "pyenv", "python", ".dotnet"}


def classify_file(path: Path) -> tuple[str, str, str, str]:
    ext = path.suffix.lower()
    if ext in {".msi", ".msix"}:
        return "installer", "installer", "安装包", "确认已完成安装且不需要离线重装后再处理。"
    if ext == ".exe":
        return "executable", "pending", "可执行程序", "可能是便携程序或安装器，请先确认用途。"
    if ext in {".gguf", ".safetensors", ".ckpt"}:
        return "ai_model", "pending", "AI 模型权重", "请先核对模型引用与重新下载成本。"
    if ext in {".iso", ".img", ".zip", ".7z", ".rar", ".tar", ".gz"}:
        return "archive", "pending", "归档或镜像", "可能是唯一备份，请先检查内容。"
    if ext in {
        ".mp4",
        ".mkv",
        ".mov",
        ".avi",
        ".mp3",
        ".flac",
        ".wav",
        ".jpg",
        ".png",
        ".psd",
        ".blend",
        ".docx",
        ".xlsx",
        ".pptx",
        ".pdf",
        ".db",
        ".sqlite",
        ".bak",
    }:
        return "personal", "user_asset", "个人资料", "可能是不可替代的个人资料，已保护。"
    return "download_artifact", "pending", "待确认文件", "文件大小不能证明用途，请先确认。"


def source_site(url: str) -> str:
    try:
        parts = urlsplit(url)
        if parts.scheme in {"http", "https"} and parts.hostname:
            return f"{parts.scheme}://{parts.hostname}"
    except ValueError:
        pass
    return ""


def conservative_directory(path: Path, label: str) -> str:
    if label == "installer":
        return "pending"
    if label == "rebuildable_cache" and path.name.lower() not in CACHE_NAMES:
        return "pending"
    return label
