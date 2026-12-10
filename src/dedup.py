from __future__ import annotations

import hashlib
import os
from pathlib import Path
from typing import Any

from .db import LineageDB
from .rules import is_forbidden_path
from .scanner import format_bytes, get_fixed_drives, is_reparse_point

SKIP_DIR_NAMES = {
    "windows",
    "winsxs",
    "system volume information",
    "$recycle.bin",
    "recovery",
    "windowsapps",
    "node_modules",
    ".git",
    "__pycache__",
}


def _partial_hash(path: Path, chunk_size: int = 65536) -> str | None:
    try:
        size = path.stat().st_size
        h = hashlib.sha256()
        with path.open("rb") as f:
            h.update(f.read(chunk_size))
            if size > chunk_size * 2:
                f.seek(max(0, size - chunk_size))
                h.update(f.read(chunk_size))
        return h.hexdigest()
    except OSError:
        return None


def _full_hash(path: Path, chunk_size: int = 1024 * 1024) -> str | None:
    try:
        h = hashlib.sha256()
        with path.open("rb") as f:
            while True:
                buf = f.read(chunk_size)
                if not buf:
                    break
                h.update(buf)
        return h.hexdigest()
    except OSError:
        return None


def scan_duplicate_large_files(
    db: LineageDB,
    min_size_mb: int = 30,
    max_groups: int = 200,
) -> dict[str, Any]:
    """
    三级高速全盘大文件查重（0 Token，零外部依赖）：
    Stage 1: 按精确字节数分组（瞬间排除 99% 非重复文件）
    Stage 2: 首尾 64KB 局部哈希（秒级过滤不同内容）
    Stage 3: 仅对最终候选做全量 SHA-256 精确校验，确保 100% 字节级一致
    """
    min_bytes = max(1, int(min_size_mb)) * 1024 * 1024
    drives = get_fixed_drives()
    user_profile = Path(os.environ.get("USERPROFILE", Path.home()))

    # 扫描范围：C 盘用户目录（避开 Windows 系统目录）+ 非 C 盘全部数据目录
    scan_roots: list[Path] = []
    for sub in ("Downloads", "Desktop", "Documents", "Videos", "Pictures", "Music"):
        p = user_profile / sub
        if p.exists():
            scan_roots.append(p)
    for drv in drives:
        if drv["drive"] != "C:":
            scan_roots.append(Path(drv["root"]))

    by_size: dict[int, list[Path]] = {}
    scanned_files = 0
    for root in scan_roots:
        stack = [root]
        while stack:
            cur = stack.pop()
            try:
                with os.scandir(cur) as it:
                    for entry in it:
                        try:
                            if entry.is_symlink() or is_reparse_point(entry.path):
                                continue
                            if entry.is_dir(follow_symlinks=False):
                                if entry.name.lower() in SKIP_DIR_NAMES or entry.name.startswith("$"):
                                    continue
                                if is_forbidden_path(entry.path):
                                    continue
                                stack.append(Path(entry.path))
                            elif entry.is_file(follow_symlinks=False):
                                sz = entry.stat(follow_symlinks=False).st_size
                                if sz >= min_bytes:
                                    by_size.setdefault(sz, []).append(Path(entry.path))
                                    scanned_files += 1
                        except OSError:
                            continue
            except OSError:
                continue

    # Stage 2: 首尾 64KB 局部哈希
    by_partial: dict[tuple[int, str], list[Path]] = {}
    for sz, paths in by_size.items():
        if len(paths) < 2:
            continue
        for p in paths:
            ph = _partial_hash(p)
            if ph:
                by_partial.setdefault((sz, ph), []).append(p)

    # Stage 3: 全量 SHA-256 确认
    groups: list[dict[str, Any]] = []
    total_wasted = 0
    for (sz, _), cand_paths in by_partial.items():
        if len(cand_paths) < 2:
            continue
        by_full: dict[str, list[Path]] = {}
        for p in cand_paths:
            fh = _full_hash(p)
            if fh:
                by_full.setdefault(fh, []).append(p)

        for fh, exact_paths in by_full.items():
            if len(exact_paths) < 2:
                continue
            # 排序策略：优先把非 C 盘（数据盘）排在第一位作为「建议保留」，C 盘副本排后面作为「建议清理」
            sorted_p = sorted(exact_paths, key=lambda x: (x.drive.upper() == "C:", len(str(x)), str(x).lower()))
            drives_involved = sorted({x.drive.upper() for x in sorted_p})
            is_cross_drive = len(drives_involved) > 1
            wasted = sz * (len(sorted_p) - 1)
            total_wasted += wasted

            files_list = []
            for idx, fp in enumerate(sorted_p):
                files_list.append(
                    {
                        "path": str(fp),
                        "drive": fp.drive.upper(),
                        "recommend_keep": idx == 0,
                        "role_hint": "建议保留（主副本）" if idx == 0 else (
                            "建议清理（C 盘重复副本）" if fp.drive.upper() == "C:" else "可清理（多余副本）"
                        ),
                    }
                )
            groups.append(
                {
                    "sha256_short": fh[:12],
                    "file_name": sorted_p[0].name,
                    "size_bytes": sz,
                    "size_human": format_bytes(sz),
                    "count": len(sorted_p),
                    "wasted_bytes": wasted,
                    "wasted_human": format_bytes(wasted),
                    "is_cross_drive": is_cross_drive,
                    "drives": drives_involved,
                    "files": files_list,
                }
            )

    groups.sort(key=lambda g: (g["is_cross_drive"], g["wasted_bytes"]), reverse=True)
    top_groups = groups[:max_groups]
    result = {
        "min_size_mb": min_size_mb,
        "scanned_large_files": scanned_files,
        "group_count": len(groups),
        "total_wasted_bytes": total_wasted,
        "total_wasted_human": format_bytes(total_wasted),
        "groups": top_groups,
    }
    db.set_meta("duplicate_groups", result)
    db.add_event(
        event_type="dedup_scan",
        details={"min_size_mb": min_size_mb, "groups": len(groups), "wasted_bytes": total_wasted},
        advice=f"全盘查重完成：发现 {len(groups)} 组重复大文件，预计可释放 {format_bytes(total_wasted)}",
        used_llm=False,
    )
    return result
