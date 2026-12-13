from __future__ import annotations

import ctypes
import shutil
import subprocess
from ctypes import wintypes
from pathlib import Path
from typing import Any

from .config import PROJECT_ROOT, is_self_protected_path
from .db import LineageDB
from .rules import LABEL_META, is_forbidden_path
from .scanner import format_bytes, is_reparse_point

FO_DELETE = 0x0003
FOF_SILENT = 0x0004
FOF_NOCONFIRMATION = 0x0010
FOF_ALLOWUNDO = 0x0040
FOF_NOERRORUI = 0x0400


class SHFILEOPSTRUCTW(ctypes.Structure):
    _fields_ = [
        ("hwnd", wintypes.HWND),
        ("wFunc", wintypes.UINT),
        ("pFrom", wintypes.LPCWSTR),
        ("pTo", wintypes.LPCWSTR),
        ("fFlags", wintypes.WORD),
        ("fAnyOperationsAborted", wintypes.BOOL),
        ("hNameMappings", ctypes.c_void_p),
        ("lpszProgressTitle", wintypes.LPCWSTR),
    ]


def send_to_recycle_bin(path: str | Path) -> tuple[bool, str]:
    """调用 Windows 原生 SHFileOperationW 将文件/目录安全移入回收站（绝不永久粉碎）。"""
    norm = str(Path(path).resolve())
    op = SHFILEOPSTRUCTW()
    op.hwnd = None
    op.wFunc = FO_DELETE
    op.pFrom = norm + "\0\0"
    op.pTo = None
    op.fFlags = FOF_ALLOWUNDO | FOF_NOCONFIRMATION | FOF_SILENT | FOF_NOERRORUI
    op.fAnyOperationsAborted = False
    op.hNameMappings = None
    op.lpszProgressTitle = None

    res = ctypes.windll.shell32.SHFileOperationW(ctypes.byref(op))
    if res == 0 and not op.fAnyOperationsAborted:
        return True, "已安全移入 Windows 回收站，可随时还原"
    return False, f"移入回收站失败（错误码 {res}，可能文件正被程序占用）"


def check_cleanup_eligibility(item: dict[str, Any]) -> tuple[bool, str]:
    """严格护栏校验：禁止清理系统禁区、用户资产、待定项或活跃软件本体。"""
    p = str(item.get("path", ""))
    label = str(item.get("label", "pending"))

    if is_forbidden_path(p):
        return False, "命中系统核心禁区，严禁清理"
    if is_self_protected_path(p):
        return False, "受保护项：禁止清理 DiskLineageAgent 程序自身或线索数据库"
    if not LABEL_META.get(label, {}).get("cleanup_allowed", False):
        zh = LABEL_META.get(label, {}).get("zh", label)
        return False, f"当前标注为「{zh}」，受保护不可批量清理（如需清理请先人工改标）"
    if item.get("is_reparse_point"):
        return False, "该目录已是符号链接/目录联接，不占 C 盘物理空间"
    if not Path(p).exists():
        return False, "路径在磁盘上已不存在"
    return True, "允许移入回收站"


def batch_recycle(
    db: LineageDB,
    path_ids: list[int],
    dry_run: bool = True,
) -> dict[str, Any]:
    """批量安全清理：支持 dry_run 预览，正式执行时仅移入 Windows 回收站并记入审计日志。"""
    items = db.get_paths_by_ids(path_ids)
    results: list[dict[str, Any]] = []
    total_reclaim_bytes = 0
    succeeded = 0
    blocked = 0

    for item in items:
        ok_elig, reason = check_cleanup_eligibility(item)
        size_bytes = int(item.get("size_bytes") or 0)
        if not ok_elig:
            blocked += 1
            results.append(
                {
                    "id": item["id"],
                    "path": item["path"],
                    "label": item["label"],
                    "size_bytes": size_bytes,
                    "size_human": format_bytes(size_bytes),
                    "status": "blocked",
                    "message": reason,
                }
            )
            continue

        if dry_run:
            total_reclaim_bytes += size_bytes
            succeeded += 1
            results.append(
                {
                    "id": item["id"],
                    "path": item["path"],
                    "label": item["label"],
                    "size_bytes": size_bytes,
                    "size_human": format_bytes(size_bytes),
                    "status": "preview_ok",
                    "message": "预览通过：正式执行时将安全移入 Windows 回收站",
                }
            )
            continue

        ok_del, msg = send_to_recycle_bin(item["path"])
        if ok_del:
            total_reclaim_bytes += size_bytes
            succeeded += 1
            db.update_path_action_status(item["id"], "recycled", note=msg)
            if size_bytes > 0:
                db.increment_parent_size(item["path"], -size_bytes)
            db.log_action(
                path_id=item["id"],
                action_type="recycle",
                source_path=item["path"],
                target_path="RecycleBin",
                size_bytes=size_bytes,
                status="ok",
                message=msg,
            )
            db.add_event(
                event_type="batch_recycle",
                entity_id=item["entity_id"],
                path=item["path"],
                details={"size_bytes": size_bytes},
                advice=msg,
                used_llm=False,
            )
            results.append(
                {
                    "id": item["id"],
                    "path": item["path"],
                    "label": item["label"],
                    "size_bytes": size_bytes,
                    "size_human": format_bytes(size_bytes),
                    "status": "recycled",
                    "message": msg,
                }
            )
        else:
            blocked += 1
            db.log_action(
                path_id=item["id"],
                action_type="recycle",
                source_path=item["path"],
                target_path="RecycleBin",
                size_bytes=size_bytes,
                status="error",
                message=msg,
            )
            results.append(
                {
                    "id": item["id"],
                    "path": item["path"],
                    "label": item["label"],
                    "size_bytes": size_bytes,
                    "size_human": format_bytes(size_bytes),
                    "status": "error",
                    "message": msg,
                }
            )

    return {
        "dry_run": dry_run,
        "requested": len(path_ids),
        "eligible_or_done": succeeded,
        "blocked_or_failed": blocked,
        "total_reclaim_bytes": total_reclaim_bytes,
        "total_reclaim_human": format_bytes(total_reclaim_bytes),
        "results": results,
    }


def migrate_with_junction(
    db: LineageDB,
    path_id: int,
    target_base_dir: str,
    dry_run: bool = True,
) -> dict[str, Any]:
    """无痛迁移目录：复制到目标盘目录 -> 原位置改名备份 -> 创建 mklink /J 目录联接 -> 备份移入回收站。"""
    item = db.get_path_by_id(path_id)
    if not item:
        return {"ok": False, "message": "未找到对应的路径记录"}

    src = Path(item["path"])
    if is_forbidden_path(str(src)):
        return {"ok": False, "message": "系统核心禁区，禁止迁移"}
    if not src.exists():
        return {"ok": False, "message": f"源路径在磁盘上已不存在（可能已被移动或清理）: {src}"}
    if is_reparse_point(src):
        return {"ok": False, "message": "该目录已经是符号链接/目录联接，无需重复迁移"}

    raw_base = target_base_dir.strip()
    if len(raw_base) == 2 and raw_base[1] == ":":
        raw_base = raw_base + "\\"
    base = Path(raw_base)
    if not base.is_absolute():
        return {"ok": False, "message": "目标目录必须是绝对路径（例如 D:\\ 或 D:\\AppCaches）"}
    try:
        if base.resolve() == PROJECT_ROOT.resolve() or PROJECT_ROOT.resolve() in base.resolve().parents:
            return {"ok": False, "message": f"按你的约定，迁移目录不能放在项目目录 {PROJECT_ROOT} 内，请另选目标路径"}
    except OSError:
        pass

    dest = base / src.name
    if dest.exists():
        return {"ok": False, "message": f"目标路径已存在: {dest}，请更换目标目录或先清理同名项"}

    size_bytes = int(item.get("size_bytes") or 0)
    try:
        free_bytes = shutil.disk_usage(base.drive + "\\").free
        if size_bytes > 0 and free_bytes < size_bytes * 1.1:
            return {
                "ok": False,
                "message": f"目标盘 {base.drive} 剩余空间不足（剩余 {format_bytes(free_bytes)}，需要约 {format_bytes(size_bytes)}）",
            }
    except OSError:
        return {"ok": False, "message": f"无法访问目标盘 {base.drive}"}

    # 情况 A：单个文件直接安全迁移（复制到目标 -> 原文件移入回收站）
    if src.is_file():
        if dry_run:
            return {
                "ok": True,
                "dry_run": True,
                "source": str(src),
                "target": str(dest),
                "size_human": format_bytes(size_bytes),
                "message": f"预览通过：将把文件 {src.name} 移动到 {dest}，原位置文件移入回收站以防万一。",
            }
        try:
            base.mkdir(parents=True, exist_ok=True)
            shutil.copy2(src, dest)
            send_to_recycle_bin(src)
            msg = f"已将文件安全迁移至 {dest}（原位置副本已移入回收站）"
            db.conn.execute(
                """
                UPDATE paths
                SET path = ?, drive = ?, action_status = 'migrated',
                    evidence = evidence || ?, recommendation = ?, last_checked = ?
                WHERE id = ?
                """,
                (
                    str(dest),
                    dest.drive.upper(),
                    f"；已迁移至 {dest}",
                    msg,
                    db.conn.execute("SELECT datetime('now', 'localtime')").fetchone()[0],
                    path_id,
                ),
            )
            db.conn.commit()
            if size_bytes > 0:
                db.increment_parent_size(str(src), -size_bytes)
                db.increment_parent_size(str(dest), size_bytes)
            db.log_action(
                path_id=path_id,
                action_type="migrate_file",
                source_path=str(src),
                target_path=str(dest),
                size_bytes=size_bytes,
                status="ok",
                message=msg,
            )
            return {"ok": True, "dry_run": False, "source": str(src), "target": str(dest), "message": msg}
        except Exception as exc:
            return {"ok": False, "message": f"迁移文件失败：{exc}"}

    # 情况 B：目录使用 mklink /J 无痛联接迁移
    if dry_run:
        return {
            "ok": True,
            "dry_run": True,
            "source": str(src),
            "target": str(dest),
            "size_human": format_bytes(size_bytes),
            "message": f"预览通过：将把目录 {src} 复制到 {dest}，并在原位置创建目录联接 (mklink /J)，原备份移入回收站。",
        }

    backup = src.with_name(src.name + ".__migrate_bak__")
    try:
        base.mkdir(parents=True, exist_ok=True)
        shutil.copytree(src, dest, symlinks=True)
        src.rename(backup)
        proc = subprocess.run(
            ["cmd", "/c", "mklink", "/J", str(src), str(dest)],
            capture_output=True,
            text=True,
            check=False,
        )
        if proc.returncode != 0:
            # 回滚原目录
            if backup.exists() and not src.exists():
                backup.rename(src)
            shutil.rmtree(dest, ignore_errors=True)
            err = (proc.stderr or proc.stdout).strip()
            return {"ok": False, "message": f"创建目录联接失败，已自动回滚原目录：{err}"}

        send_to_recycle_bin(backup)
        msg = f"已无痛迁移至 {dest} 并建立目录联接，原备份已移入回收站"
        # 1. 原 C 盘路径已变为目录联接：物理占用归零，标记 is_reparse_point = 1
        db.conn.execute(
            """
            UPDATE paths
            SET size_bytes = 0, is_reparse_point = 1, action_status = 'migrated',
                evidence = evidence || ?, recommendation = ?
            WHERE id = ?
            """,
            (f"；已通过 mklink /J 迁移至 {dest}", msg, path_id),
        )
        db.conn.commit()
        # 2. 在目标盘同步登记新落户的物理目录
        db.upsert_path(
            entity_id=item["entity_id"],
            path=str(dest),
            role="migrated_target",
            size_bytes=size_bytes,
            risk_level="caution",
            label="active_app",
            what_is_it=f"从 {src.drive} 迁移来的目录 ({src.name})",
            purpose=item.get("purpose") or f"由原路径 {src} 通过目录联接指向此处。",
            evidence=f"无痛迁移目标目录（原位置 {src} 已建联接）",
            recommendation="已成功迁移至数据盘，保持现状即可（切勿单独删除，否则原联接会失效）。",
            delete_impact="高风险：原 C 盘目录通过联接指向此处，删除会导致对应软件数据丢失或无法启动。",
        )
        if size_bytes > 0:
            db.increment_parent_size(str(src), -size_bytes)
            db.increment_parent_size(str(dest), size_bytes)
        db.log_action(
            path_id=path_id,
            action_type="migrate_junction",
            source_path=str(src),
            target_path=str(dest),
            size_bytes=size_bytes,
            status="ok",
            message=msg,
        )
        db.add_event(
            event_type="migrate_junction",
            entity_id=item["entity_id"],
            path=str(src),
            details={"target": str(dest), "size_bytes": size_bytes},
            advice=msg,
            used_llm=False,
        )
        return {"ok": True, "dry_run": False, "source": str(src), "target": str(dest), "message": msg}
    except Exception as exc:
        if backup.exists() and not src.exists():
            try:
                backup.rename(src)
            except OSError:
                pass
        return {"ok": False, "message": f"迁移过程中发生异常（可能目录正被占用，请先关闭对应软件）：{exc}"}


def recycle_subpath(db: LineageDB, subpath: str, dry_run: bool = True) -> dict[str, Any]:
    """外科手术式精准清理：只将活跃目录下的冗余旧版本或缓存子目录移入回收站，受系统禁区与环境变量双重保护。"""
    from .scanner import calc_dir_size_readonly, collect_env_path_refs

    p = Path(subpath)
    if is_forbidden_path(str(p)):
        return {"ok": False, "message": "命中系统核心禁区，严禁清理"}
    if is_self_protected_path(p):
        return {"ok": False, "message": "受保护项：禁止清理 DiskLineageAgent 程序自身或线索数据库"}
    if not p.exists():
        return {"ok": False, "message": "目标子路径已不存在"}

    env_refs = collect_env_path_refs()
    norm = str(p).lower().rstrip("\\")
    for ref_path, vars_list in env_refs.items():
        if ref_path == norm or ref_path.startswith(norm + "\\"):
            return {
                "ok": False,
                "message": f"该子目录正被系统环境变量（{', '.join(sorted(set(vars_list))[:3])}）直接引用，已自动拦截防误删！",
            }

    size_bytes = calc_dir_size_readonly(p, max_files=30_000, max_seconds=1.5)[0] if p.is_dir() else p.stat().st_size
    if dry_run:
        return {
            "ok": True,
            "dry_run": True,
            "path": str(p),
            "size_human": format_bytes(size_bytes),
            "message": f"预览通过：将把 {p}（约 {format_bytes(size_bytes)}）安全移入 Windows 回收站，不影响同级其他活跃版本。",
        }

    ok_del, msg = send_to_recycle_bin(p)
    if ok_del:
        if size_bytes > 0:
            db.increment_parent_size(str(p), -size_bytes)
        db.log_action(
            path_id=None,
            action_type="recycle_subpath",
            source_path=str(p),
            target_path="RecycleBin",
            size_bytes=size_bytes,
            status="ok",
            message=msg,
        )
        db.add_event(
            event_type="recycle_subpath",
            path=str(p),
            details={"size_bytes": size_bytes},
            advice=f"精准子目录清理：{msg}",
            used_llm=False,
        )
        return {"ok": True, "dry_run": False, "path": str(p), "size_human": format_bytes(size_bytes), "message": msg}
    return {"ok": False, "message": msg}
