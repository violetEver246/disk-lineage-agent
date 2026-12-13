"""Shared validation at preview and execution time, including legacy records."""

import ctypes
from pathlib import Path

from .classify import CACHE_NAMES, classify_file, conservative_directory
from .config import PROJECT_ROOT, is_self_protected_path
from .rules import LABEL_META, is_forbidden_path
from .scanner import collect_env_path_refs, is_reparse_point


def validate_path(p: Path, *, destination=False):
    if not p.is_absolute() or len(p.drive) != 2 or ".." in p.parts or ":" in str(p)[2:]:
        raise ValueError("仅支持本机绝对路径。")
    if ctypes.windll.kernel32.GetDriveTypeW(p.anchor) != 3:
        raise ValueError("仅支持本机固定磁盘，不能操作网络或可移动磁盘。")
    if not destination and (not p.exists() or p == Path(p.anchor)):
        raise ValueError("路径不存在或为盘符根目录。")
    if any(is_reparse_point(x) for x in (p, *p.parents)):
        raise ValueError("路径包含符号链接或目录联接，请核对真实位置。")
    resolved = p.resolve(strict=not destination)
    if resolved != p or is_forbidden_path(str(resolved)) or is_self_protected_path(resolved):
        raise ValueError("路径受系统、联接或程序自身保护。")
    if resolved == PROJECT_ROOT or PROJECT_ROOT in resolved.parents or resolved in PROJECT_ROOT.parents:
        raise ValueError("不能操作本程序及其所在目录。")
    if not destination:
        if len(p.parts) == 2 and p.name.lower() in {
            "users",
            "program files",
            "program files (x86)",
            "programdata",
        }:
            raise ValueError("禁止操作系统或应用根目录。")
        if resolved == Path.home() or resolved in Path.home().parents:
            raise ValueError("不能操作用户主目录及上级目录。")
        for ref in collect_env_path_refs():
            if Path(ref).is_relative_to(p):
                raise ValueError("路径正被环境变量引用。")
    return resolved


def normalize_label(p: Path, label: str, confirmed=False):
    if confirmed:
        return label
    if label == "installer":
        return classify_file(p)[1] if p.is_file() else "pending"
    return conservative_directory(p, label)


def cleanup_guard(db, p: Path, processes=()):
    validate_path(p)
    for _, exe in processes:
        if Path(exe).is_relative_to(p):
            raise ValueError("路径中有运行中的程序，请先退出。")
    for row in db.conn.execute(
        "SELECT path,label,user_confirmed,action_status,role FROM paths WHERE action_status NOT IN ('recycled','missing')"
    ):
        other = Path(row["path"])
        if not (p.is_relative_to(other) or other.is_relative_to(p)):
            continue
        label = normalize_label(other, row["label"], row["user_confirmed"])
        if label in {"pending", "user_asset", "system_core"} or row["role"] == "migrated_target":
            raise ValueError("当前路径或关联的上下级路径受保护，请先检查账本标注。")
        if other.is_relative_to(p) and not LABEL_META.get(label, {}).get("cleanup_allowed"):
            raise ValueError("目标包含活跃软件或受保护记录。")
        if row["action_status"] == "migrated":
            raise ValueError("迁移记录受保护。")


def is_cache_candidate(db, p):
    parent = db.conn.execute(
        "SELECT label FROM paths WHERE path = ? COLLATE NOCASE AND action_status = 'none'", (str(p.parent),)
    ).fetchone()
    return bool(parent and parent["label"] == "active_app" and p.is_dir() and p.name.lower() in CACHE_NAMES)
