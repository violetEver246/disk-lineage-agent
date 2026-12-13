from __future__ import annotations

import ctypes
import json
import os
import re
import shutil
import stat
import subprocess
import time
import winreg
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
from datetime import datetime
from itertools import islice
from pathlib import Path
from typing import Any, Callable

from .classify import (
    CACHE_NAMES,
    INSTALLER_EXTS,
    VERSION_ROOTS,
    classify_file,
    conservative_directory,
)
from .config import REPORTS_DIR, is_self_protected_path
from .db import LineageDB
from .rules import LABEL_META, is_forbidden_path, match_builtin_rule

FILE_ATTRIBUTE_REPARSE_POINT = 0x0400
DRIVE_FIXED = 3

GENERIC_ENV_VARS = {
    "USERPROFILE",
    "LOCALAPPDATA",
    "_LOCALAPPDATA",
    "APPDATA",
    "PROGRAMDATA",
    "ALLUSERSPROFILE",
    "HOME",
    "HOMEPATH",
    "PUBLIC",
    "WINDIR",
    "SYSTEMROOT",
    "SYSTEMDRIVE",
    "PROGRAMFILES",
    "PROGRAMFILES(X86)",
    "COMMONPROGRAMFILES",
    "COMMONPROGRAMFILES(X86)",
}

EXEC_EXTS = {".exe", ".dll", ".pyd", ".node", ".cmd", ".bat", ".ps1", ".msi"}
RUNTIME_DIR_NAMES = {
    "bin",
    "runtimes",
    "runtime",
    "lib",
    "libs",
    "venv",
    ".venv",
    "jre",
    "jdk",
    "node_modules",
}
CACHE_DIR_NAMES = CACHE_NAMES
VERSION_NAME_RE = re.compile(
    r"(?:^|[.\-_vV\s])(\d+(?:\.\d+){1,3}|v\d+|20\d{2}(?:\.\d+)?|python\d{2,3})(?:$|[.\-_\s])", re.IGNORECASE
)


def build_delete_impact(label: str, path_str: str, what_is_it: str = "") -> str:
    """用大白话+使用场景，明确告诉用户删除该文件/目录会带来什么具体影响。"""
    low = path_str.lower()
    if label == "system_core":
        if low.endswith("hiberfil.sys"):
            return "不要手动删文件！若你平时只用「关机/睡眠」、几乎不用「休眠」，管理员运行 powercfg -h off 即可安全释放，不影响正常开关机。"
        if low.endswith("pagefile.sys"):
            return (
                "严禁删除！强行删除会导致内存不足闪退或系统崩溃；只能通过 Windows 高级系统设置迁移到 D 盘。"
            )
        return "严禁删除！属于 Windows 核心组件，强行删除会导致蓝屏、无法开机或系统异常。"
    if label == "rebuildable_cache":
        return "请关闭相关应用并核对内容。缓存可能需要联网重建，也可能包含尚未同步的数据。"
    if label == "installer":
        return "请确认已安装、能够重新获取且没有个人资料，再考虑回收。"
    if label == "orphan_residue":
        return "对应软件已卸载，删除通常无影响；请先确认里面没有你想留着的旧存档或导出文件。"
    if label == "user_asset":
        return "高风险（不可再生）：删除会直接丢掉你的个人代码、笔记、文档或资料，已加锁保护。"
    if label == "pending":
        return "用途未明（已保护）：怕误删你随手保存的草稿或文件，请先确认用途再改标处理。"
    return "不可整目录删除（否则软件会打不开或丢配置）；仅对已核实用途的子目录进行操作。"


def analyze_dir_insights(path: Path, fp: DirFingerprint, env_refs: dict[str, list[str]]) -> dict[str, Any]:
    """深度分析目录内部两类高价值可优化点：1) 多版本并存冗余（如多个 JDK/SDK/IDE）；2) 内部可重建缓存子目录，并生成可直接执行的前置子操作。"""
    versioned_children: list[dict[str, Any]] = []
    sub_caches: list[str] = []

    if path.exists() and path.is_dir() and not is_reparse_point(path):
        for child_name in fp.child_dirs:
            child_path = path / child_name
            low_c = child_name.lower()
            if low_c in CACHE_DIR_NAMES:
                sub_caches.append(child_name)
            if path.name.lower() in VERSION_ROOTS and VERSION_NAME_RE.search(child_name):
                matched_env = _match_env_refs(child_path, env_refs)
                versioned_children.append(
                    {
                        "name": child_name,
                        "path": str(child_path),
                        "env_vars": matched_env,
                        "is_active": bool(matched_env),
                    }
                )

    redundant_versions: list[str] = []
    active_versions: list[str] = []
    if len(versioned_children) >= 2:
        active_versions = [v["name"] for v in versioned_children if v["is_active"]]
        if active_versions:
            redundant_versions = [v["name"] for v in versioned_children if not v["is_active"]]
        else:
            sorted_v = sorted(
                (v["name"] for v in versioned_children), key=lambda n: tuple(map(int, re.findall(r"\d+", n)))
            )
            active_versions = [sorted_v[-1]]
            redundant_versions = sorted_v[:-1]

    # 生成可直接展示在主列表上的精准清理子项（带真实体积与删除影响）
    sub_actions: list[dict[str, Any]] = []
    if not is_forbidden_path(str(path)):
        # 版本号不能证明没有项目依赖，版本候选仅展示。
        for cname in sorted(set(sub_caches))[:5]:
            if cname in redundant_versions:
                continue
            cp = path / cname
            if cp.exists() and not is_reparse_point(cp):
                csz, _ = calc_dir_size_readonly(cp, max_files=15_000, max_seconds=0.5)
                if csz >= 20 * 1024 * 1024:  # 仅前置展示 >= 20 MB 的缓存子目录，避免刷屏
                    sub_actions.append(
                        {
                            "name": cname,
                            "path": str(cp),
                            "kind": "sub_cache",
                            "kind_zh": "可重建缓存子目录",
                            "size_bytes": csz,
                            "size_human": format_bytes(csz),
                            "impact": "基于目录名称识别。请关闭应用，确认无离线资料后再处理，重建缓存可能需要联网。",
                        }
                    )

    return {
        "version_count": len(versioned_children),
        "active_versions": active_versions,
        "redundant_versions": redundant_versions,
        "sub_caches": sorted(set(sub_caches))[:6],
        "sub_actions": sub_actions,
    }


def format_bytes(num: int) -> str:
    value = float(num)
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if abs(value) < 1024.0:
            return f"{value:.2f} {unit}"
        value /= 1024.0
    return f"{value:.2f} PB"


def normalize_token(text: str) -> str:
    return re.sub(r"[^a-z0-9\u4e00-\u9fff]+", "", text.lower())


def is_reparse_point(path: str | Path) -> bool:
    try:
        st = os.lstat(path)
        attrs = getattr(st, "st_file_attributes", 0)
        return bool(attrs & FILE_ATTRIBUTE_REPARSE_POINT) or stat.S_ISLNK(st.st_mode)
    except OSError:
        return False


def get_fixed_drives() -> list[dict[str, Any]]:
    drives: list[dict[str, Any]] = []
    bitmask = ctypes.windll.kernel32.GetLogicalDrives()
    for idx in range(26):
        if not (bitmask & (1 << idx)):
            continue
        letter = chr(ord("A") + idx)
        root = f"{letter}:\\"
        dtype = ctypes.windll.kernel32.GetDriveTypeW(root)
        if dtype != DRIVE_FIXED:
            continue
        try:
            usage = shutil.disk_usage(root)
            drives.append(
                {
                    "drive": f"{letter}:",
                    "root": root,
                    "total": usage.total,
                    "used": usage.used,
                    "free": usage.free,
                    "used_pct": round(usage.used / usage.total * 100, 1) if usage.total else 0.0,
                }
            )
        except OSError:
            continue
    return drives


@dataclass
class InstalledApp:
    canonical_key: str
    name: str
    publisher: str
    version: str
    install_location: str
    install_drive: str
    tokens: set[str]


@dataclass
class DirFingerprint:
    child_dirs: list[str] = field(default_factory=list)
    grandchild_dirs: list[str] = field(default_factory=list)
    exec_samples: list[str] = field(default_factory=list)
    runtime_markers: list[str] = field(default_factory=list)
    cache_markers: list[str] = field(default_factory=list)

    @property
    def has_runtime_or_exec(self) -> bool:
        return bool(self.exec_samples or self.runtime_markers)

    @property
    def all_name_tokens(self) -> set[str]:
        tokens: set[str] = set()
        for name in self.child_dirs + self.grandchild_dirs:
            t = normalize_token(name)
            if len(t) >= 3 and t not in {
                "bin",
                "lib",
                "app",
                "src",
                "data",
                "cache",
                "temp",
                "logs",
                "runtimes",
                "default",
                "common",
            }:
                tokens.add(t)
        return tokens


def probe_dir_fingerprint(path: Path, max_entries_per_dir: int = 80) -> DirFingerprint:
    """向内探测 2 层目录指纹：识别子目录名（如 Codex）、运行环境标记（bin/runtimes）及可执行文件。"""
    fp = DirFingerprint()
    if is_reparse_point(path):
        return fp
    try:
        if not path.exists() or not path.is_dir():
            return fp
    except OSError:
        return fp

    try:
        level1 = list(islice(os.scandir(path), max_entries_per_dir))
    except OSError:
        return fp

    for e1 in level1:
        name1 = e1.name
        low1 = name1.lower()
        try:
            if e1.is_dir(follow_symlinks=False):
                fp.child_dirs.append(name1)
                if low1 in RUNTIME_DIR_NAMES:
                    fp.runtime_markers.append(name1)
                if low1 in CACHE_DIR_NAMES:
                    fp.cache_markers.append(name1)
                # 钻取第 2 层
                try:
                    for e2 in islice(os.scandir(e1.path), 40):
                        name2 = e2.name
                        low2 = name2.lower()
                        if e2.is_dir(follow_symlinks=False):
                            fp.grandchild_dirs.append(name2)
                            if low2 in RUNTIME_DIR_NAMES:
                                fp.runtime_markers.append(f"{name1}/{name2}")
                            if low2 in CACHE_DIR_NAMES:
                                fp.cache_markers.append(f"{name1}/{name2}")
                        elif e2.is_file(follow_symlinks=False):
                            if Path(name2).suffix.lower() in EXEC_EXTS and len(fp.exec_samples) < 8:
                                fp.exec_samples.append(f"{name1}/{name2}")
                except OSError:
                    continue
            elif e1.is_file(follow_symlinks=False):
                if Path(name1).suffix.lower() in EXEC_EXTS and len(fp.exec_samples) < 8:
                    fp.exec_samples.append(name1)
        except OSError:
            continue

    fp.runtime_markers = sorted(set(fp.runtime_markers))[:8]
    fp.cache_markers = sorted(set(fp.cache_markers))[:8]
    return fp


def _extract_drive_from_hint(text: str) -> str:
    m = re.search(r"([A-Za-z]:)\\", text or "")
    return m.group(1).upper() if m else ""


def collect_installed_apps() -> list[InstalledApp]:
    reg_locations = [
        (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"),
        (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall"),
        (winreg.HKEY_CURRENT_USER, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"),
    ]
    seen: dict[str, InstalledApp] = {}

    for hive, subkey in reg_locations:
        try:
            root_key = winreg.OpenKey(hive, subkey)
        except OSError:
            continue

        with root_key:
            i = 0
            while True:
                try:
                    child_name = winreg.EnumKey(root_key, i)
                    i += 1
                except OSError:
                    break

                try:
                    with winreg.OpenKey(root_key, child_name) as item_key:

                        def read_val(name: str) -> str:
                            try:
                                val, _ = winreg.QueryValueEx(item_key, name)
                                return str(val).strip()
                            except OSError:
                                return ""

                        display_name = read_val("DisplayName")
                        if not display_name:
                            continue
                        publisher = read_val("Publisher")
                        version = read_val("DisplayVersion")
                        install_loc = read_val("InstallLocation").strip('"')
                        display_icon = read_val("DisplayIcon")
                        uninstall_str = read_val("UninstallString")

                        drive = (
                            _extract_drive_from_hint(install_loc)
                            or _extract_drive_from_hint(display_icon)
                            or _extract_drive_from_hint(uninstall_str)
                        )

                        key = f"app:{normalize_token(display_name)}"
                        if key in seen and seen[key].install_location:
                            continue

                        tokens = set()
                        for raw in (display_name, publisher, Path(install_loc).name if install_loc else ""):
                            t = normalize_token(raw)
                            if len(t) >= 3:
                                tokens.add(t)
                            for part in re.split(r"[\s\-_.,()]+", raw.lower()):
                                pt = normalize_token(part)
                                if len(pt) >= 3 and pt not in {
                                    "inc",
                                    "ltd",
                                    "llc",
                                    "corp",
                                    "corporation",
                                    "software",
                                    "technologies",
                                    "microsoft",
                                    "windows",
                                    "update",
                                    "health",
                                    "tools",
                                }:
                                    tokens.add(pt)

                        seen[key] = InstalledApp(
                            canonical_key=key,
                            name=display_name,
                            publisher=publisher,
                            version=version,
                            install_location=install_loc,
                            install_drive=drive,
                            tokens=tokens,
                        )
                except OSError:
                    continue

    return list(seen.values())


def collect_start_menu_tokens() -> dict[str, str]:
    """收集开始菜单快捷方式名称，补充捕获 Electron / 便携 / 商店软件入口。"""
    tokens: dict[str, str] = {}
    roots = [
        Path(os.environ.get("APPDATA", "")) / "Microsoft" / "Windows" / "Start Menu" / "Programs",
        Path(os.environ.get("PROGRAMDATA", r"C:\ProgramData"))
        / "Microsoft"
        / "Windows"
        / "Start Menu"
        / "Programs",
    ]
    for root in roots:
        try:
            if not root.exists():
                continue
            for dirpath, _, filenames in os.walk(root):
                for fn in filenames:
                    if not fn.lower().endswith(".lnk"):
                        continue
                    stem = Path(fn).stem
                    tok = normalize_token(stem)
                    if len(tok) >= 3:
                        tokens[tok] = stem
                    for part in re.split(r"[\s\-_.,()]+", stem.lower()):
                        pt = normalize_token(part)
                        if len(pt) >= 4:
                            tokens.setdefault(pt, stem)
        except OSError:
            continue
    return tokens


def collect_running_process_paths() -> list[tuple[str, str]]:
    """快速采集当前运行中进程的名称与路径，作为活跃运行环境的铁证。"""
    try:
        proc = subprocess.run(
            [
                "powershell",
                "-NoProfile",
                "-Command",
                "Get-Process | Where-Object {$_.Path} | Select-Object Name, Path | ConvertTo-Json -Compress",
            ],
            capture_output=True,
            text=True,
            timeout=4,
            check=False,
        )
        if proc.returncode != 0 or not proc.stdout.strip():
            return []
        data = json.loads(proc.stdout)
        if isinstance(data, dict):
            data = [data]
        return [(str(item.get("Name", "")), str(item.get("Path", ""))) for item in data if item.get("Path")]
    except Exception:
        return []


def collect_user_home_tool_dirs(user_profile: Path) -> dict[str, Path]:
    """收集用户主目录下的工具配置目录（如 .codex、.workbuddy、.jdks），用于跨目录横向串联。"""
    mapping: dict[str, Path] = {}
    if not user_profile.exists():
        return mapping
    try:
        for entry in os.scandir(user_profile):
            if not entry.is_dir(follow_symlinks=False):
                continue
            name = entry.name
            if name.startswith(".") or name.lower() in {"ideaprojects", "pycharmprojects", "scoop"}:
                tok = normalize_token(name)
                if len(tok) >= 3:
                    mapping[tok] = Path(entry.path)
    except OSError:
        pass
    return mapping


def collect_env_path_refs() -> dict[str, list[str]]:
    """收集环境变量中引用的具体路径（排除 USERPROFILE 等宽泛父目录变量）。"""
    refs: dict[str, list[str]] = {}
    for var_name, raw_val in os.environ.items():
        if not raw_val or var_name.upper() in GENERIC_ENV_VARS:
            continue
        for segment in raw_val.split(";"):
            seg = segment.strip().strip('"')
            if len(seg) >= 3 and seg[1:3] == ":\\":
                norm = seg.lower().rstrip("\\")
                refs.setdefault(norm, []).append(var_name)
    return refs


LARGE_FILE_THRESHOLD_BYTES = 200 * 1024 * 1024  # 200 MB


def classify_large_file(path_str: str) -> tuple[str, str]:
    ext = Path(path_str).suffix.lower()
    low = path_str.lower()
    if low.endswith("hiberfil.sys"):
        return "系统休眠文件", "不用休眠功能时，可管理员运行 powercfg -h off 安全释放"
    if low.endswith("pagefile.sys"):
        return "虚拟内存分页文件", "严禁手动删除；可在系统高级设置中迁至 D 盘或调小上限"
    if ext in {".vhdx", ".vhd", ".vmdk", ".vdi"}:
        return "WSL2 / Docker / 虚拟机磁盘", "可通过 wsl --export/import 或 Docker 设置迁移至数据盘并压缩"
    if ext in {".gguf", ".safetensors", ".ckpt", ".pt", ".pth", ".bin", ".onnx"}:
        return "AI 模型权重 / 二进制大文件", "确认仍在使用的模型可集中迁至数据盘，废弃模型可移入回收站"
    if ext in {".iso", ".img", ".wim", ".esd"}:
        return "系统/光盘镜像文件", "安装完毕后通常无需保留在高速系统盘，可归档或清理"
    if ext in {".zip", ".7z", ".rar", ".tar", ".gz", ".xz"}:
        return "大型压缩包", "若已解压使用，原始压缩包通常属于重复占用，可清理"
    if ext in {".dmp", ".hdmp", ".mdmp"}:
        return "崩溃转储文件", "程序崩溃时生成的调试快照，排查完毕后可安全清理"
    if ext in {".mp4", ".mkv", ".mov", ".avi", ".flv"}:
        return "大型视频/录屏文件", "建议归档至大容量数据盘，避免占满 C 盘"
    if ext in {".exe", ".msi", ".msix"}:
        return "大型安装包", "对应软件安装完成后，安装包本身通常可移入回收站"
    if ext in {".pak", ".pck", ".assets", ".bundle", ".blk"}:
        return "游戏资源包", "游戏本体核心资源，切勿手动删除，如需腾空间请卸载或整体迁移游戏"
    return "超大单文件", "建议确认归属后决定保留、归档至数据盘或清理"


def calc_dir_size_readonly(
    path: Path,
    max_files: int | None = 80_000,
    max_seconds: float | None = 2.0,
    collect_large_files: list[dict[str, Any]] | None = None,
    large_threshold: int = LARGE_FILE_THRESHOLD_BYTES,
) -> tuple[int, bool]:
    """只读计算目录物理占用（跳过符号链接/目录联接；max_seconds=None 表示无截断精确统计）。"""
    if is_reparse_point(path):
        return 0, True

    total = 0
    file_count = 0
    deadline = (time.monotonic() + max_seconds) if max_seconds is not None else None
    stack = [path]
    truncated = False
    drive = path.drive.upper() or "?"
    while stack:
        if (max_files is not None and file_count >= max_files) or (
            deadline is not None and time.monotonic() >= deadline
        ):
            truncated = True
            break
        current = stack.pop()
        try:
            with os.scandir(current) as it:
                for index, entry in enumerate(it):
                    if deadline is not None and index % 128 == 0 and time.monotonic() >= deadline:
                        return total, True
                    try:
                        if (
                            entry.is_symlink()
                            or entry.stat(follow_symlinks=False).st_file_attributes
                            & FILE_ATTRIBUTE_REPARSE_POINT
                        ):
                            continue
                        if entry.is_file(follow_symlinks=False):
                            fsize = entry.stat(follow_symlinks=False).st_size
                            total += fsize
                            file_count += 1
                            if collect_large_files is not None and fsize >= large_threshold:
                                cat, adv = classify_large_file(entry.path)
                                collect_large_files.append(
                                    {
                                        "path": entry.path,
                                        "drive": drive,
                                        "size_bytes": fsize,
                                        "ext": Path(entry.name).suffix.lower(),
                                        "category": cat,
                                        "advice": adv,
                                    }
                                )
                            if max_files is not None and file_count >= max_files:
                                truncated = True
                                break
                        elif entry.is_dir(follow_symlinks=False):
                            stack.append(Path(entry.path))
                    except OSError:
                        truncated = True
        except OSError:
            truncated = True
    return total, truncated


def _match_installed_app(
    dir_name: str, child_tokens: set[str], apps: list[InstalledApp]
) -> InstalledApp | None:
    candidates = {normalize_token(dir_name)} | child_tokens
    candidates = {c for c in candidates if len(c) >= 3}
    for tok in candidates:
        for app in apps:
            if tok in app.tokens:
                return app
    return None


def _match_env_refs(dir_path: Path, env_refs: dict[str, list[str]]) -> list[str]:
    norm = str(dir_path).lower().rstrip("\\")
    matched_vars: list[str] = []
    for ref_path, vars_list in env_refs.items():
        if ref_path == norm or ref_path.startswith(norm + "\\") or norm.startswith(ref_path + "\\"):
            matched_vars.extend(vars_list)
    return sorted(set(matched_vars))


def _match_running_processes(dir_path: Path, procs: list[tuple[str, str]]) -> list[str]:
    norm = str(dir_path).lower().rstrip("\\")
    matched: list[str] = []
    for pname, ppath in procs:
        if ppath.lower().startswith(norm + "\\"):
            matched.append(pname)
    return sorted(set(matched))


def index_artifact(db: LineageDB, eid: int, p: Path, size: int) -> None:
    role, label, category, impact = classify_file(p)
    db.upsert_path(
        entity_id=eid,
        path=str(p),
        role=role,
        size_bytes=size,
        risk_level="safe" if label == "installer" else "caution",
        label=label,
        what_is_it=f"{category} ({p.suffix})",
        purpose=impact,
        delete_impact=impact,
        evidence=f"{p.parent} · {format_bytes(size)}",
        recommendation=impact,
    )


def _scan_downloads_and_desktop(db: LineageDB, user_profile: Path) -> int:
    """轻量索引 Downloads 中的安装包/大文件，以及 Desktop 上意义不明确的文件（计算真实体积，修复 0 B 问题）。"""
    added = 0
    downloads = user_profile / "Downloads"
    if downloads.exists():
        try:
            for entry in os.scandir(downloads):
                if not entry.is_file(follow_symlinks=False):
                    continue
                p = Path(entry.path)
                ext = p.suffix.lower()
                try:
                    size = entry.stat(follow_symlinks=False).st_size
                except OSError:
                    continue
                if ext in INSTALLER_EXTS or size >= 50 * 1024 * 1024:
                    rule = match_builtin_rule(p.name)
                    if is_self_protected_path(p):
                        continue
                    ename = rule.software_name if rule else p.stem
                    eid = db.upsert_entity(
                        canonical_key=f"dl:{normalize_token(ename)}",
                        name=ename,
                        kind="artifact",
                        status="downloaded",
                        install_drive=p.drive.upper(),
                    )
                    index_artifact(db, eid, p, size)
                    added += 1
        except OSError:
            pass

    desktop = user_profile / "Desktop"
    if desktop.exists():
        try:
            for entry in os.scandir(desktop):
                p = Path(entry.path)
                if p.suffix.lower() in {".lnk", ".ini", ".url"} or is_self_protected_path(p):
                    continue
                is_dir = entry.is_dir(follow_symlinks=False)
                try:
                    if is_dir:
                        size, _ = calc_dir_size_readonly(p, max_files=20_000, max_seconds=1.0)
                    else:
                        size = entry.stat(follow_symlinks=False).st_size
                except OSError:
                    size = 0
                eid = db.upsert_entity(
                    canonical_key=f"pending:{normalize_token(p.name)}",
                    name=p.name,
                    kind="user_item",
                    status="pending",
                    install_drive=p.drive.upper(),
                )
                db.upsert_path(
                    entity_id=eid,
                    path=str(p),
                    role="desktop_item",
                    size_bytes=size,
                    risk_level="caution",
                    label="pending",
                    what_is_it=f"桌面{'文件夹' if is_dir else '文件'}: {p.name}",
                    purpose="用户随手放置在桌面的项目，具体用途尚不明确。",
                    evidence="位于桌面且无明确软件依赖归属 → 自动静默归入『待定』池保护",
                    recommendation="保持待定不误删；有空时可在控制台一键改标为「用户资产」或移入归档/清理。",
                )
                added += 1
        except OSError:
            pass

    return added


def run_full_scan(
    db: LineageDB,
    cfg: dict[str, Any],
    mode: str = "quick",
    progress_cb: Callable[[str, int, int, str], None] | None = None,
) -> dict[str, Any]:
    r"""
    执行四维全盘只读扫描：
    - mode='quick': 快速模式（单目录 2s 采样，适合日常快速刷新）
    - mode='full':  完整扫描模式（无时间/文件数截断，多线程全量统计 + C:\Windows + 超大单文件 Top 500 + 全盘空间对账）
    """
    is_exact = mode == "full"
    dir_max_files = None if is_exact else 80_000
    dir_max_seconds = None if is_exact else 2.0

    def report_progress(stage: str, cur: int, tot: int, detail: str = "") -> None:
        if progress_cb:
            progress_cb(stage, cur, tot, detail)

    report_progress("初始化全盘基础信息", 0, 100, "正在采集盘符、注册表软件、环境变量与运行进程...")
    scan_cfg = cfg.get("scan", {})
    min_size_bytes = int(scan_cfg.get("min_dir_size_mb", 50)) * 1024 * 1024
    top_n = int(scan_cfg.get("top_n_dirs", 60))

    drives = get_fixed_drives()
    apps = collect_installed_apps()
    env_refs = collect_env_path_refs()
    start_menu_tokens = collect_start_menu_tokens()
    running_procs = collect_running_process_paths()
    user_profile = Path(os.environ.get("USERPROFILE", Path.home()))
    home_tool_dirs = collect_user_home_tool_dirs(user_profile)
    observations = {}
    collected_large_files: list[dict[str, Any]] = []
    blackholes: list[dict[str, Any]] = []

    # 预先采集所有非 C 盘一级目录，用于与 C 盘 AppData 做跨盘横向串联（如 D:\AppX <-> C:\AppData\...\AppX）
    non_c_tool_dirs: dict[str, Path] = {}
    for drv in drives:
        if drv["drive"] == "C:":
            continue
        root = Path(drv["root"])
        try:
            for entry in os.scandir(root):
                if not entry.is_dir(follow_symlinks=False):
                    continue
                if entry.name.startswith("$") or entry.name.lower() in {
                    "system volume information",
                    "recovery",
                }:
                    continue
                tok = normalize_token(entry.name)
                if len(tok) >= 3:
                    non_c_tool_dirs[tok] = Path(entry.path)
                for part in re.split(r"[\s\-_.,()]+", entry.name.lower()):
                    pt = normalize_token(part)
                    if len(pt) >= 4 and pt not in {
                        "program",
                        "files",
                        "tool",
                        "tools",
                        "download",
                        "launcher",
                    }:
                        non_c_tool_dirs.setdefault(pt, Path(entry.path))
        except OSError:
            continue

    # 1. 将全盘已安装软件写入实体表，并计算其安装目录的真实体积（修复 0 B 问题）
    app_entity_ids: dict[str, int] = {}
    installations = set()
    with db.atomic():
        for app in apps:
            eid = db.upsert_entity(
                canonical_key=app.canonical_key,
                name=app.name,
                kind="software",
                publisher=app.publisher,
                version=app.version,
                status="active",
                install_drive=app.install_drive,
            )
            app_entity_ids[app.canonical_key] = eid
            if app.install_location:
                try:
                    app_dir = Path(app.install_location)
                    exists_ok = app_dir.exists()
                except OSError:
                    exists_ok = False
                if exists_ok:
                    installations.add(app_dir)
                    app_size = 0
                    db.upsert_path(
                        entity_id=eid,
                        path=app.install_location,
                        role="app_root",
                        size_bytes=app_size,
                        risk_level="caution",
                        label="active_app",
                        what_is_it=f"已安装软件本体「{app.name}」",
                        purpose=f"程序主运行目录（发布者: {app.publisher or '未知'}，版本: {app.version or '未知'}）。",
                        evidence=f"注册表已安装程序（位于 {app.install_drive or '本机'}）",
                        recommendation="软件本体目录，如需移除请走系统正常卸载流程。",
                        is_reparse_point=is_reparse_point(app.install_location),
                    )

    # 2. 扫描 C 盘重点目录（补全 AppData\LocalLow、Program Files、隐藏系统大文件）
    c_target_roots = [
        (user_profile / "AppData" / "Local", "cache"),
        (user_profile / "AppData" / "LocalLow", "cache"),
        (user_profile / "AppData" / "Roaming", "user_data"),
        (Path(os.environ.get("PROGRAMDATA", r"C:\ProgramData")), "program_data"),
        (Path(r"C:\Program Files"), "program_files"),
        (Path(r"C:\Program Files (x86)"), "program_files"),
        (user_profile, "user_home"),
    ]

    findings: list[dict[str, Any]] = []
    seen_paths: set[str] = set()

    # 2a. 扫描 C:\ 根目录隐藏/系统大文件（hiberfil.sys、pagefile.sys、swapfile.sys 等）
    root_system_files = {
        "hiberfil.sys": (
            "Windows 休眠镜像文件 (hiberfil.sys)",
            "用于在电脑休眠时将内存状态保存到硬盘。如果平时只用「关机/睡眠」不用「休眠」，它就在白占空间。",
            "严禁直接删除！若不需要休眠功能，可以管理员身份运行 `powercfg -h off` 安全释放全部空间。",
        ),
        "pagefile.sys": (
            "Windows 虚拟内存分页文件 (pagefile.sys)",
            "当物理内存不足时，Windows 将部分内存页交换到此文件，保障程序不崩溃。",
            "严禁手动删除！可在「系统属性 -> 高级 -> 性能设置 -> 虚拟内存」中将其迁移到 D 盘或调小上限。",
        ),
        "swapfile.sys": (
            "Windows UWP/商店应用交换文件 (swapfile.sys)",
            "系统用于挂起现代应用（UWP）内存状态的专用交换文件。",
            "属于系统核心文件，请勿手动删除。",
        ),
    }
    try:
        for entry in os.scandir("C:\\"):
            if not entry.is_file(follow_symlinks=False):
                continue
            low_name = entry.name.lower()
            if low_name not in root_system_files:
                continue
            try:
                fsize = entry.stat(follow_symlinks=False).st_size
            except OSError:
                continue
            if fsize < min_size_bytes:
                continue
            what_it, purpose_txt, rec_txt = root_system_files[low_name]
            blackholes.append(
                {
                    "name": what_it,
                    "path": entry.path,
                    "size_bytes": fsize,
                    "size_human": format_bytes(fsize),
                    "advice": rec_txt,
                }
            )
            cat_lf, adv_lf = classify_large_file(entry.path)
            collected_large_files.append(
                {
                    "path": entry.path,
                    "drive": "C:",
                    "size_bytes": fsize,
                    "ext": ".sys",
                    "category": cat_lf,
                    "advice": adv_lf,
                }
            )
            eid = db.upsert_entity(
                canonical_key=f"sysfile:{low_name}",
                name=what_it,
                kind="system_file",
                status="active",
                install_drive="C:",
            )
            ev_txt = "C:\\ 根目录隐藏系统文件（通过底层目录扫描捕获）"
            db.upsert_path(
                entity_id=eid,
                path=entry.path,
                role="system_file",
                size_bytes=fsize,
                risk_level="forbidden",
                label="system_core",
                what_is_it=what_it,
                purpose=purpose_txt,
                evidence=ev_txt,
                recommendation=rec_txt,
            )
            findings.append(
                {
                    "path": entry.path,
                    "entity_name": what_it,
                    "role": "system_file",
                    "label": "system_core",
                    "what_is_it": what_it,
                    "purpose": purpose_txt,
                    "size_bytes": fsize,
                    "size_human": format_bytes(fsize),
                    "risk_level": "forbidden",
                    "evidence": ev_txt,
                    "recommendation": rec_txt,
                    "is_reparse_point": False,
                }
            )
    except OSError:
        pass

    # 2b. 仅在精确建档(full)模式下，统计 C:\Windows 主要子目录（纳入空间对账，标为系统核心保护）
    windows_accounted_bytes = 0
    if is_exact:
        win_root = Path(os.environ.get("WINDIR", r"C:\Windows"))
        win_special_advice = {
            "winsxs": "Windows 组件存储，严禁手动删除！可用管理员 CMD 运行 `Dism /Online /Cleanup-Image /StartComponentCleanup` 安全瘦身。",
            "softwaredistribution": "Windows 更新下载缓存，可通过「磁盘清理 -> 清理系统文件」或停止 wuauserv 后安全清理。",
            "installer": "MSI 软件安装/修复缓存，切勿直接整目录删除（否则部分软件无法卸载或更新）。",
            "temp": "Windows 系统临时目录，通常可安全清理（跳过占用文件）。",
        }
        report_progress("精确统计系统目录", 15, 100, "正在统计 C:\\Windows 空间分布（不修改任何系统文件）...")
        try:
            win_subdirs = [
                Path(e.path)
                for e in os.scandir(win_root)
                if e.is_dir(follow_symlinks=False) and not is_reparse_point(e.path)
            ]
        except OSError:
            win_subdirs = []

        def _measure_win(wp: Path) -> tuple[Path, int]:
            sz, _ = calc_dir_size_readonly(
                wp, max_files=None, max_seconds=None, collect_large_files=collected_large_files
            )
            return wp, sz

        with ThreadPoolExecutor(max_workers=6) as pool:
            for wp, wsz in pool.map(_measure_win, win_subdirs):
                windows_accounted_bytes += wsz
                low_w = wp.name.lower()
                if wsz >= min_size_bytes:
                    adv = win_special_advice.get(low_w, "Windows 操作系统核心目录，严禁手动删除。")
                    if low_w in win_special_advice:
                        blackholes.append(
                            {
                                "name": f"Windows 系统目录 ({wp.name})",
                                "path": str(wp),
                                "size_bytes": wsz,
                                "size_human": format_bytes(wsz),
                                "advice": adv,
                            }
                        )
                    eid = db.upsert_entity(
                        canonical_key=f"syswin:{low_w}",
                        name=f"Windows / {wp.name}",
                        kind="system_dir",
                        status="active",
                        install_drive="C:",
                    )
                    db.upsert_path(
                        entity_id=eid,
                        path=str(wp),
                        role="system_windows",
                        size_bytes=wsz,
                        risk_level="forbidden",
                        label="system_core",
                        what_is_it=f"Windows 系统目录 ({wp.name})",
                        purpose="操作系统核心文件、更新组件或安装缓存。",
                        evidence="完整扫描扫描（系统核心目录，已加锁保护）",
                        recommendation=adv,
                    )

    # 并行测量 C 盘目标目录体积，大幅缩短无截断精确建档耗时
    c_candidates: list[tuple[Path, str]] = []
    for root, default_role in c_target_roots:
        if not root.exists():
            continue
        try:
            entries = list(os.scandir(root))
        except OSError:
            continue
        for entry in entries:
            if not entry.is_dir(follow_symlinks=False):
                continue
            p = Path(entry.path)
            norm_p = str(p).lower()
            if norm_p in seen_paths:
                continue
            if default_role == "user_home" and entry.name.lower() in {"appdata", "desktop", "downloads"}:
                continue
            seen_paths.add(norm_p)
            if is_reparse_point(p):
                continue
            c_candidates.append((p, default_role))

    report_progress(
        "扫描 C 盘目录与指纹",
        30,
        100,
        f"共 {len(c_candidates)} 个 C 盘目录（{'精确无截断' if is_exact else '快速采样'}）...",
    )

    def _measure_c_dir(item: tuple[Path, str]) -> tuple[Path, str, int, bool]:
        p, role = item
        local_large: list[dict[str, Any]] = []
        sz, trunc = calc_dir_size_readonly(
            p,
            max_files=dir_max_files,
            max_seconds=dir_max_seconds,
            collect_large_files=local_large if is_exact else None,
        )
        if local_large:
            collected_large_files.extend(local_large)
        return p, role, sz, trunc

    c_measured: list[tuple[Path, str, int, bool]] = []
    with ThreadPoolExecutor(max_workers=6) as pool:
        futs = [pool.submit(_measure_c_dir, c) for c in c_candidates]
        done_cnt = 0
        for fut in as_completed(futs):
            c_measured.append(fut.result())
            done_cnt += 1
            if done_cnt % 10 == 0 or done_cnt == len(c_candidates):
                pct = 30 + int(35 * done_cnt / max(1, len(c_candidates)))
                report_progress(
                    "扫描 C 盘目录与指纹", pct, 100, f"已完成 {done_cnt}/{len(c_candidates)} 个 C 盘目录"
                )

    c_accounted_bytes = windows_accounted_bytes + sum(
        b["size_bytes"]
        for b in blackholes
        if str(b["path"]).upper().startswith("C:\\")
        and not str(b["path"]).lower().startswith("c:\\windows\\")
    )

    for p, default_role, size_bytes, truncated in c_measured:
        if not truncated:
            observations[p] = size_bytes
        c_accounted_bytes += size_bytes
        if size_bytes < min_size_bytes and not truncated:
            continue
        entry_name = p.name
        reparse = False

        # 核心升级：向内探测 2 层目录指纹！
        fp = probe_dir_fingerprint(p)
        child_tokens = fp.all_name_tokens
        probe_text = f"{entry_name} {' '.join(fp.child_dirs)} {p}"

        matched_app = _match_installed_app(entry_name, child_tokens, apps)
        matched_env = _match_env_refs(p, env_refs)
        matched_procs = _match_running_processes(p, running_procs)
        builtin_rule = match_builtin_rule(probe_text)

        # 横向串联：检查内部子目录是否命中用户主目录或数据盘的活跃工具（如 AppX <-> .appx，GameLauncher <-> D:\GameLauncher）
        linked_home_tools: list[tuple[str, Path]] = []
        for tok in {normalize_token(entry_name)} | child_tokens:
            if tok in home_tool_dirs and home_tool_dirs[tok].resolve() != p.resolve():
                linked_home_tools.append((tok, home_tool_dirs[tok]))
            if tok in non_c_tool_dirs and non_c_tool_dirs[tok].resolve() != p.resolve():
                linked_home_tools.append((tok, non_c_tool_dirs[tok]))

        # 补充入口：开始菜单快捷方式匹配
        matched_shortcuts: list[str] = []
        for tok in {normalize_token(entry_name)} | child_tokens:
            if tok in start_menu_tokens:
                matched_shortcuts.append(start_menu_tokens[tok])
        matched_shortcuts = sorted(set(matched_shortcuts))[:3]

        evidence_parts: list[str] = []
        if truncated and not reparse:
            evidence_parts.append("部分统计（采样或权限受限）")
        if fp.child_dirs:
            evidence_parts.append(f"内部子目录: {', '.join(fp.child_dirs[:4])}")
        if fp.has_runtime_or_exec:
            markers = fp.runtime_markers[:3] + fp.exec_samples[:2]
            evidence_parts.append(f"检测到程序运行环境/可执行文件: {', '.join(markers)}")
        if matched_procs:
            evidence_parts.append(f"当前正在运行进程: {', '.join(matched_procs[:3])}")
        if linked_home_tools:
            linked_str = ", ".join(str(lp) for _, lp in linked_home_tools[:2])
            evidence_parts.append(f"横向串联到活跃工具配置目录: {linked_str}")
        if matched_shortcuts:
            evidence_parts.append(f"命中开始菜单快捷方式: {', '.join(matched_shortcuts)}")
        if matched_app:
            drive_note = f"本体位于 {matched_app.install_drive}" if matched_app.install_drive else "已安装"
            evidence_parts.append(f"关联注册表软件「{matched_app.name}」（{drive_note}）")
        if matched_env:
            evidence_parts.append(f"被环境变量精准引用: {', '.join(matched_env[:4])}")
        if builtin_rule:
            evidence_parts.append(f"命中本地知识库: {builtin_rule.software_name}")

        # 严格「疑罪从无」分类决策（绝不把“没查到”误标为疑似卸载残留！）
        insights = analyze_dir_insights(p, fp, env_refs)
        if insights["redundant_versions"]:
            evidence_parts.append(
                f"检测到 {insights['version_count']} 个并存版本（当前在用/最新: {', '.join(insights['active_versions'])}；冗余候选: {', '.join(insights['redundant_versions'])}）"
            )
        if insights["sub_caches"]:
            evidence_parts.append(f"内部含可重建缓存子目录: {', '.join(insights['sub_caches'][:4])}")

        if is_forbidden_path(str(p)):
            risk = "forbidden"
            label = "system_core"
            what_is_it = f"Windows 系统核心目录 ({entry_name})"
            purpose = "操作系统正常运行所必需的系统组件与底层文件。"
            recommendation = "系统核心禁区，严禁手动删除。"
        elif fp.has_runtime_or_exec or matched_procs or linked_home_tools:
            label = "active_app"
            risk = "caution"
            primary_name = f"{entry_name} / {fp.child_dirs[0]}" if fp.child_dirs else entry_name
            what_is_it = f"活跃软件运行环境 ({primary_name})"
            purpose = "包含程序运行所需的二进制文件（bin/runtimes/exe/dll）或与本机工具强联动，删除会导致对应工具无法启动。"
            if insights["redundant_versions"]:
                recommendation = (
                    f"检测到多个并存版本！当前在用/最新: {', '.join(insights['active_versions'])}；"
                    f"请在版本管理器中核实（{', '.join(insights['redundant_versions'])}）的使用情况。"
                )
            elif insights["sub_caches"]:
                recommendation = (
                    f"不可整目录删除，但内部包含可清理缓存子目录（{', '.join(insights['sub_caches'][:4])}），"
                    "可点「深度思考」精准只清理这些缓存子目录。"
                )
            else:
                recommendation = "属于活跃运行环境本体，禁止批量清理！如确实需要释放 C 盘空间，请使用「无痛迁移」或通过官方渠道卸载。"
        elif builtin_rule:
            risk = builtin_rule.risk_level
            label = builtin_rule.default_label
            what_is_it = builtin_rule.what_is_it
            purpose = builtin_rule.purpose
            recommendation = builtin_rule.migration_strategy
            if "projects" in entry_name.lower():
                label = "user_asset"
                what_is_it = f"代码工程目录 ({entry_name})"
                purpose = "存放用户编写的项目源码与工程文件。"
                recommendation = "属于用户个人代码资产，切勿清理；如占空间可手动整体移至 D 盘。"
        elif matched_app or matched_env or matched_shortcuts:
            label = "active_app"
            if matched_app and matched_app.install_drive and matched_app.install_drive != "C:":
                risk = "migrate"
                what_is_it = f"跨盘软件「{matched_app.name}」的 C 盘数据/缓存目录"
                purpose = (
                    f"为位于 {matched_app.install_drive} 的「{matched_app.name}」保存本地配置或运行缓存。"
                )
                recommendation = f"软件本体在 {matched_app.install_drive}，但缓存落在 C 盘；建议改软件设置或使用无痛迁移到数据盘。"
            else:
                risk = "caution"
                ref_name = (
                    matched_app.name
                    if matched_app
                    else (matched_shortcuts[0] if matched_shortcuts else entry_name)
                )
                what_is_it = f"活跃软件/环境关联目录 ({ref_name})"
                purpose = "被当前系统环境变量、快捷方式或已安装程序使用。"
                recommendation = "关联活跃软件，建议先在软件内清理缓存，勿直接整目录删除。"
        else:
            risk = "caution"
            label = "pending"
            what_is_it = f"用途待确认目录 ({entry_name})"
            purpose = (
                "暂未在注册表、进程、环境变量或知识库中查到明确归属，可能是便携软件、新工具数据或历史残留。"
            )
            evidence_parts.append("遵循「疑罪从无」原则 → 归入『待定』保护池，禁止误删")
            recommendation = "请点击「深度思考」查看内部目录树与线索后再人工改标，绝不盲目清理。"

        if conservative_directory(p, label) != label:
            label, risk = "pending", "caution"
            what_is_it, purpose = f"待确认目录 ({p.name})", "仅名称匹配，不能确认整个目录均可重建。"
            recommendation = "请先检查内容，默认保护。"
        if linked_home_tools:
            tool_tok, _ = linked_home_tools[0]
            entity_key = f"tool:{tool_tok}"
            entity_name = f"{entry_name} / {tool_tok}"
            entity_id = db.upsert_entity(
                canonical_key=entity_key,
                name=entity_name,
                kind="software",
                status="active",
                install_drive="C:",
            )
        elif matched_app:
            entity_id = app_entity_ids[matched_app.canonical_key]
            entity_name = matched_app.name
        else:
            cname = builtin_rule.software_name if builtin_rule else entry_name
            entity_id = db.upsert_entity(
                canonical_key=f"dir:{normalize_token(entry_name)}",
                name=cname,
                kind="directory",
                status=label,
                install_drive="C:",
            )
            entity_name = cname

        evidence = "；".join(evidence_parts)
        del_impact = build_delete_impact(label, str(p), what_is_it)
        db.upsert_path(
            entity_id=entity_id,
            path=str(p),
            role=default_role,
            size_bytes=size_bytes,
            risk_level=risk,
            evidence=evidence,
            recommendation=recommendation,
            is_reparse_point=reparse,
            label=label,
            what_is_it=what_is_it,
            purpose=purpose,
            delete_impact=del_impact,
            sub_actions=insights["sub_actions"] if label == "active_app" else [],
        )
        findings.append(
            {
                "path": str(p),
                "entity_name": entity_name,
                "role": default_role,
                "label": label,
                "what_is_it": what_is_it,
                "purpose": purpose,
                "size_bytes": size_bytes,
                "size_human": format_bytes(size_bytes),
                "risk_level": risk,
                "evidence": evidence,
                "recommendation": recommendation,
                "is_reparse_point": reparse,
            }
        )

    findings.sort(key=lambda x: x["size_bytes"], reverse=True)
    top_findings = findings[:top_n]

    # 3. 轻量索引 Downloads 安装包与 Desktop 待定项
    extra_indexed = _scan_downloads_and_desktop(db, user_profile)
    for name in ("Downloads", "Desktop"):
        folder = user_profile / name
        if folder.is_dir() and not is_reparse_point(folder) and user_profile.drive.upper() == "C:":
            size, partial = calc_dir_size_readonly(
                folder, dir_max_files, dir_max_seconds, collected_large_files if is_exact else None
            )
            c_accounted_bytes += size
            if not partial:
                observations[folder] = size

    # 4. 全面扫描非 C 盘（D:\ 等）一级目录与 Program Files，写入线索库并做四维标注
    report_progress("扫描数据盘目录", 70, 100, "正在统计 D:\\ 等数据盘全部目录体积与超大单文件...")
    other_drive_dirs: list[dict[str, Any]] = []
    drive_accounted: dict[str, int] = {"C:": c_accounted_bytes}
    personal_dir_hints = {
        "personal",
        "notes",
        "documents",
        "docs",
        "photo",
        "photos",
        "pictures",
        "music",
        "video",
        "videos",
        "study",
        "work",
        "backup",
    }
    d_tasks: list[tuple[str, Path, str]] = []
    for drv in drives:
        if drv["drive"] == "C:":
            continue
        drive_accounted[drv["drive"]] = 0
        drv_root = Path(drv["root"])
        scan_roots = [(drv_root, "data_drive_root")]
        if (drv_root / "Program Files").exists():
            scan_roots.append((drv_root / "Program Files", "program_files"))

        for sroot, srole in scan_roots:
            try:
                entries = list(os.scandir(sroot))
            except OSError:
                continue
            for entry in entries:
                if entry.name.startswith("$") or entry.name.lower() in {
                    "system volume information",
                    "recovery",
                }:
                    continue
                p = Path(entry.path)
                # 数据盘根目录下的单个文件：先拦截 pagefile.sys/hiberfil.sys 等隐藏系统文件，再纳入普通大文件/安装包
                if entry.is_file(follow_symlinks=False) and srole == "data_drive_root":
                    low_fn = entry.name.lower()
                    ext = p.suffix.lower()
                    try:
                        fsize = entry.stat(follow_symlinks=False).st_size
                    except OSError:
                        continue
                    if is_exact and fsize >= LARGE_FILE_THRESHOLD_BYTES and not is_forbidden_path(str(p)):
                        cat, adv = classify_large_file(str(p))
                        collected_large_files.append(
                            dict(
                                path=str(p),
                                drive=drv["drive"],
                                size_bytes=fsize,
                                ext=ext,
                                category=cat,
                                advice=adv,
                            )
                        )
                    if low_fn in root_system_files or is_forbidden_path(str(p)):
                        if fsize >= min_size_bytes:
                            what_it, purpose_txt, rec_txt = root_system_files.get(
                                low_fn,
                                (
                                    f"Windows 隐藏系统文件 ({entry.name})",
                                    "受操作系统保护的隐藏系统文件（资源管理器默认隐藏）。",
                                    "严禁手动删除！",
                                ),
                            )
                            eid = db.upsert_entity(
                                canonical_key=f"sysfile:{drv['drive'].lower()}:{low_fn}",
                                name=what_it,
                                kind="system_file",
                                status="active",
                                install_drive=drv["drive"],
                            )
                            db.upsert_path(
                                entity_id=eid,
                                path=str(p),
                                role="system_file",
                                size_bytes=fsize,
                                risk_level="forbidden",
                                label="system_core",
                                what_is_it=what_it,
                                purpose=purpose_txt
                                + "（Windows 默认隐藏受保护系统文件，资源管理器中通常不可见）",
                                evidence=f"{drv['drive']}\\ 根目录隐藏系统文件（已加锁防误删）",
                                recommendation=rec_txt,
                                delete_impact=build_delete_impact("system_core", str(p)),
                            )
                            drive_accounted[drv["drive"]] = drive_accounted.get(drv["drive"], 0) + fsize
                        continue
                    if is_self_protected_path(p):
                        drive_accounted[drv["drive"]] = drive_accounted.get(drv["drive"], 0) + fsize
                        continue
                    if ext not in INSTALLER_EXTS and fsize < 50 * 1024 * 1024:
                        drive_accounted[drv["drive"]] += fsize
                    if ext in INSTALLER_EXTS or fsize >= 50 * 1024 * 1024:
                        rule = match_builtin_rule(p.name)
                        ename = rule.software_name if rule else p.stem
                        eid = db.upsert_entity(
                            canonical_key=f"dl:{drv['drive'].lower()}:{normalize_token(ename)}",
                            name=ename,
                            kind="artifact",
                            status="downloaded",
                            install_drive=drv["drive"],
                        )
                        index_artifact(db, eid, p, fsize)
                        drive_accounted[drv["drive"]] = drive_accounted.get(drv["drive"], 0) + fsize
                    continue
                if not entry.is_dir(follow_symlinks=False):
                    continue
                if srole == "data_drive_root":
                    other_drive_dirs.append({"drive": drv["drive"], "path": entry.path, "name": entry.name})
                if is_reparse_point(p):
                    continue
                if srole == "data_drive_root" and entry.name.lower() == "program files":
                    continue
                d_tasks.append((drv["drive"], p, srole))

    def _measure_d_dir(task: tuple[str, Path, str]) -> tuple[str, Path, str, int, bool]:
        drv_letter, p, srole = task
        local_large: list[dict[str, Any]] = []
        d_size, d_trunc = calc_dir_size_readonly(
            p,
            max_files=None if is_exact else 40_000,
            max_seconds=None if is_exact else 1.5,
            collect_large_files=local_large if is_exact else None,
        )
        if local_large:
            collected_large_files.extend(local_large)
        return drv_letter, p, srole, d_size, d_trunc

    d_measured: list[tuple[str, Path, str, int, bool]] = []
    with ThreadPoolExecutor(max_workers=6) as pool:
        futs = [pool.submit(_measure_d_dir, t) for t in d_tasks]
        done_d = 0
        for fut in as_completed(futs):
            d_measured.append(fut.result())
            done_d += 1
            if done_d % 5 == 0 or done_d == len(d_tasks):
                pct = 70 + int(25 * done_d / max(1, len(d_tasks)))
                report_progress("扫描数据盘目录", pct, 100, f"已完成 {done_d}/{len(d_tasks)} 个数据盘目录")

    for drv_letter, p, srole, d_size, d_trunc in d_measured:
        if not d_trunc:
            observations[p] = d_size
        drive_accounted[drv_letter] = drive_accounted.get(drv_letter, 0) + d_size
        entry_name = p.name
        fp = probe_dir_fingerprint(p)
        probe_text = f"{entry_name} {' '.join(fp.child_dirs)} {p}"
        matched_app = _match_installed_app(entry_name, fp.all_name_tokens, apps)
        matched_env = _match_env_refs(p, env_refs)
        matched_procs = _match_running_processes(p, running_procs)
        builtin_rule = match_builtin_rule(probe_text)

        ev_parts: list[str] = [f"位于数据盘 {drv_letter}"]
        if d_trunc:
            ev_parts.append("部分统计（采样或权限受限）")
        if fp.child_dirs:
            ev_parts.append(f"内部子目录: {', '.join(fp.child_dirs[:4])}")
        if fp.has_runtime_or_exec:
            markers = fp.runtime_markers[:3] + fp.exec_samples[:2]
            ev_parts.append(f"检测到程序运行环境/可执行文件: {', '.join(markers)}")
        if matched_procs:
            ev_parts.append(f"当前正在运行进程: {', '.join(matched_procs[:3])}")
        if matched_app:
            ev_parts.append(f"关联注册表软件「{matched_app.name}」")
        if matched_env:
            ev_parts.append(f"被环境变量精准引用: {', '.join(matched_env[:4])}")

        low_name = entry_name.lower()
        if low_name in personal_dir_hints or any(
            k in low_name for k in ("personal", "note", "document", "工作", "笔记", "个人")
        ):
            lbl = "user_asset"
            rsk = "caution"
            what_it = f"数据盘个人资料/文档目录 ({entry_name})"
            purp = "存放个人笔记、文档或重要资料。"
            rec = "属于用户个人资产，永久保护，勿误删。"
        elif fp.has_runtime_or_exec or matched_procs or matched_app or matched_env:
            lbl = "active_app"
            rsk = "caution"
            what_it = f"数据盘活跃软件/工具本体 ({entry_name})"
            purp = "安装在数据盘的程序本体、游戏启动器或开发工具环境（含可执行文件）。"
            rec = "已在数据盘合理存放，如需移除请走正常卸载流程。"
        elif "download" in low_name or "netdisk" in low_name:
            lbl = "installer"
            rsk = "migrate"
            what_it = f"下载/网盘接收目录 ({entry_name})"
            purp = "存放网盘或浏览器下载的文件、压缩包与安装包。"
            rec = "定期整理已安装或已归档的旧下载文件，释放数据盘空间。"
        elif builtin_rule:
            lbl = builtin_rule.default_label
            rsk = builtin_rule.risk_level
            what_it = builtin_rule.what_is_it
            purp = builtin_rule.purpose
            rec = builtin_rule.migration_strategy
        else:
            lbl = "pending"
            rsk = "caution"
            what_it = f"数据盘目录 ({entry_name})"
            purp = "位于数据盘的自定义目录，用途暂不明确。"
            ev_parts.append("遵循「疑罪从无」原则 → 归入『待定』保护池")
            rec = "请点击「深度思考」查看内部结构后决定改为「用户资产」或归档清理。"

        eid = (
            app_entity_ids[matched_app.canonical_key]
            if matched_app
            else db.upsert_entity(
                canonical_key=f"data:{drv_letter.lower()}:{normalize_token(entry_name)}",
                name=entry_name,
                kind="software" if lbl == "active_app" else "directory",
                status=lbl,
                install_drive=drv_letter,
            )
        )
        if conservative_directory(p, lbl) != lbl:
            lbl, rsk = "pending", "caution"
            what_it, purp, rec = f"待确认目录 ({p.name})", "缺少可清理证据。", "请先核对内容，默认保护。"
        d_insights = analyze_dir_insights(p, fp, env_refs)
        if d_insights["redundant_versions"]:
            ev_parts.append(
                f"检测到 {d_insights['version_count']} 个并存版本（当前在用/最新: {', '.join(d_insights['active_versions'])}；冗余候选: {', '.join(d_insights['redundant_versions'])}）"
            )
            rec = f"检测到并存冗余版本（{', '.join(d_insights['redundant_versions'])}），请到相应版本管理器核对项目依赖。"
        db.upsert_path(
            entity_id=eid,
            path=str(p),
            role=srole,
            size_bytes=d_size,
            risk_level=rsk,
            evidence="；".join(ev_parts),
            recommendation=rec,
            is_reparse_point=False,
            label=lbl,
            what_is_it=what_it,
            purpose=purp,
            delete_impact=build_delete_impact(lbl, str(p), what_it),
            sub_actions=d_insights["sub_actions"] if lbl == "active_app" else [],
        )

    app_updates = []
    for directory in installations:
        measured = observations.get(directory)
        if measured is None:
            measured, _ = calc_dir_size_readonly(directory, max_files=30_000, max_seconds=0.8)
        app_updates.append((measured, str(directory)))
    with db.atomic():
        db.conn.executemany(
            "UPDATE paths SET size_bytes=? WHERE path=? COLLATE NOCASE AND role='app_root'", app_updates
        )

    # 5. 保存超大单文件 Top 500、空间对账与隐形黑洞结果
    if is_exact:
        dedup_lf: dict[str, dict[str, Any]] = {}
        for lf in collected_large_files:
            dedup_lf[lf["path"].lower()] = lf
        top_large_files = sorted(dedup_lf.values(), key=lambda x: x["size_bytes"], reverse=True)[:500]
        db.replace_large_files(top_large_files)
    else:
        top_large_files = db.list_large_files(limit=500)

    reconciliation: dict[str, dict[str, Any]] = {}
    for drv in drives:
        d_key = drv["drive"]
        used = int(drv["used"])
        acct = min(used, int(drive_accounted.get(d_key, 0)))
        unacct = max(0, used - acct)
        reconciliation[d_key] = {
            "drive": d_key,
            "used_bytes": used,
            "used_human": format_bytes(used),
            "accounted_bytes": acct,
            "accounted_human": format_bytes(acct),
            "accounted_pct": round(acct / used * 100, 1) if used else 0.0,
            "uncounted_bytes": unacct,
            "uncounted_human": format_bytes(unacct),
            "mode": mode,
            "note": (
                "未计入部分通常来自：系统还原点(System Volume Information)、商店应用(WindowsApps)、回收站($Recycle.Bin)及低于阈值的零散文件。"
                if is_exact
                else "当前为快速采样模式（单目录 2s 上限）；运行「完整扫描」可减少采样差额。"
            ),
        }

    blackholes.sort(key=lambda x: x["size_bytes"], reverse=True)
    db.set_meta("reconciliation", reconciliation)
    db.set_meta("blackholes", blackholes)
    if is_exact:
        db.set_meta(
            "baseline_status",
            {"completed": True, "completed_at": datetime.now().isoformat(timespec="seconds")},
        )

    # 清理旧版扫描留下的 Windows 历史兼容性 0 B 联接记录，以及磁盘上已不存在的幽灵路径
    db.conn.execute(
        "DELETE FROM paths WHERE is_reparse_point = 1 AND size_bytes = 0 AND action_status != 'migrated' AND user_confirmed=0"
    )
    db.conn.commit()
    stale_ids: list[int] = []
    for row in db.conn.execute(
        "SELECT id, path FROM paths WHERE action_status NOT IN ('recycled','missing')"
    ).fetchall():
        rp = Path(row["path"])
        try:
            exists_now = rp.exists() or is_reparse_point(rp)
        except OSError:
            exists_now = True
        if not exists_now and rp.anchor and Path(rp.anchor).exists():
            stale_ids.append(int(row["id"]))
    if stale_ids:
        placeholders = ",".join("?" for _ in stale_ids)
        db.conn.execute(f"UPDATE paths SET action_status='missing' WHERE id IN ({placeholders})", stale_ids)
    db.conn.commit()

    db.add_event(
        event_type="full_baseline_scan" if is_exact else "quick_scan",
        details={
            "mode": mode,
            "drives": len(drives),
            "installed_apps": len(apps),
            "c_large_dirs_found": len(findings),
            "downloads_desktop_indexed": extra_indexed,
            "large_files_found": len(top_large_files),
        },
        used_llm=False,
    )

    report_path = _write_markdown_report(drives, apps, top_findings, other_drive_dirs)
    db.save_snapshot(mode, observations, drives)
    report_progress("完成", 100, 100, "扫描与对账完成")
    return {
        "mode": mode,
        "drives": drives,
        "reconciliation": reconciliation,
        "blackholes": blackholes,
        "large_files_count": len(top_large_files),
        "installed_apps_count": len(apps),
        "findings": top_findings,
        "other_drive_dirs": other_drive_dirs,
        "report_path": str(report_path),
    }


def _write_markdown_report(
    drives: list[dict[str, Any]],
    apps: list[InstalledApp],
    findings: list[dict[str, Any]],
    other_drive_dirs: list[dict[str, Any]],
) -> Path:
    ts = datetime.now().strftime("%Y%m%d_%H%M%S")
    report_path = REPORTS_DIR / f"scan_{ts}.md"

    lines = [
        f"# 全盘只读诊断报告 ({datetime.now().strftime('%Y-%m-%d %H:%M:%S')})",
        "",
        "> 本报告由本地零 Token 四维扫描器只读生成（含内部 2 层指纹探测、跨目录横向串联与「疑罪从无」保护）。",
        "",
        "## 1. 全盘容量概况",
        "",
        "| 盘符 | 总容量 | 已用 | 剩余 | 使用率 |",
        "| --- | ---: | ---: | ---: | ---: |",
    ]
    for d in drives:
        lines.append(
            f"| `{d['drive']}` | {format_bytes(d['total'])} | {format_bytes(d['used'])} | {format_bytes(d['free'])} | {d['used_pct']}% |"
        )

    lines.extend(
        [
            "",
            f"## 2. 全盘已安装软件统计：共索引 **{len(apps)}** 个注册表程序",
            "",
            "## 3. C 盘重点大户与四维证据链（Top 列表）",
            "",
            "| 标注 | 大小 | 目录路径 | 它是什么 / 有什么用 | 证据链 | 建议动作 |",
            "| --- | ---: | --- | --- | --- | --- |",
        ]
    )
    for item in findings:
        lbl_zh = str(LABEL_META.get(item["label"], {}).get("zh", item["label"]))
        path_esc = item["path"].replace("|", "\\|")
        desc_esc = f"{item['what_is_it']}：{item['purpose']}".replace("|", "\\|")
        ev_esc = (item["evidence"] or "-").replace("|", "\\|")
        rec_esc = (item["recommendation"] or "-").replace("|", "\\|")
        lines.append(
            f"| {lbl_zh} | {item['size_human']} | `{path_esc}` | {desc_esc} | {ev_esc} | {rec_esc} |"
        )

    if other_drive_dirs:
        lines.extend(["", "## 4. 数据盘一级目录索引（迁移选址参考）", ""])
        by_drive: dict[str, list[str]] = {}
        for item in other_drive_dirs:
            by_drive.setdefault(item["drive"], []).append(item["name"])
        for drv, names in sorted(by_drive.items()):
            lines.append(
                f"- **{drv}** ({len(names)} 个目录): " + ", ".join(f"`{n}`" for n in sorted(names)[:25])
            )

    report_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return report_path
