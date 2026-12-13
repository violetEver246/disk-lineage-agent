from __future__ import annotations

import _winapi
import ctypes
import os
import shutil
from pathlib import Path
from typing import Any

from .config import is_self_protected_path
from .db import LineageDB
from .dedup import _full_hash, verify_duplicate
from .policy import cleanup_guard, is_cache_candidate, normalize_label, validate_path
from .recycle import send_to_recycle_bin
from .rules import LABEL_META, is_forbidden_path
from .scanner import collect_running_process_paths, format_bytes, is_reparse_point


def check_cleanup_eligibility(item: dict[str, Any]) -> tuple[bool, str]:
    """严格护栏校验：禁止清理系统禁区、用户资产、待定项或活跃软件本体。"""
    p = str(item.get("path", ""))
    label = normalize_label(Path(p), str(item.get("label", "pending")), item.get("user_confirmed"))

    if is_forbidden_path(p):
        return False, "命中系统核心禁区，严禁清理"
    if is_self_protected_path(p):
        return False, "受保护项：禁止清理 DiskLineageAgent 程序自身或线索数据库"
    if not LABEL_META.get(label, {}).get("cleanup_allowed", False):
        zh = LABEL_META.get(label, {}).get("zh", label)
        return False, f"当前标注为「{zh}」，受保护不可批量清理（如需清理请先人工改标）"
    if item.get("action_status", "none") != "none" or item.get("role") == "migrated_target":
        return False, "该项已处理或已迁移，请核对状态。"
    if item.get("is_reparse_point"):
        return False, "该目录已是符号链接/目录联接，不占 C 盘物理空间"
    if not Path(p).exists():
        return False, "路径在磁盘上已不存在"
    return True, "允许移入回收站"


def batch_recycle(
    db: LineageDB,
    path_ids: list[int],
    dry_run: bool = True,
    approved: set[int] | None = None,
) -> dict[str, Any]:
    """批量安全清理：支持 dry_run 预览，正式执行时仅移入 Windows 回收站并记入审计日志。"""
    items = db.get_paths_by_ids(path_ids)
    results: list[dict[str, Any]] = []
    total_reclaim_bytes = 0
    succeeded = 0
    blocked = 0

    processes = collect_running_process_paths() if items else []
    targets = [Path(i["path"]) for i in items]
    for item in items:
        ok_elig, reason = check_cleanup_eligibility(item)
        path = Path(item["path"])
        if approved is not None and item["id"] not in approved:
            ok_elig, reason = False, "预览未批准此项。"
        if ok_elig:
            try:
                cleanup_guard(db, path, processes)
                if any(p in path.parents or path in p.parents for p in targets):
                    raise ValueError("同时选中了上下级目录，请分别处理。")
            except (ValueError, OSError) as exc:
                ok_elig, reason = False, str(exc)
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
            with db.atomic():
                db.mark_removed(path, "recycled", msg)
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


def _manifest(root):
    result = {}
    stack = [root]
    while stack:
        p = stack.pop()
        st = p.lstat()
        if is_reparse_point(p):
            raise ValueError(f"包含联接或符号链接，无法安全复制：{p}")
        if p.is_dir():
            stack.extend(p.iterdir())
            result[p.relative_to(root)] = None
        elif p.is_file() and st.st_nlink == 1:
            result[p.relative_to(root)] = (st.st_size, st.st_mtime_ns)
        else:
            raise ValueError(f"不支持硬链接或特殊文件：{p}")
    return result


def _copy_verified(src, dest, manifest):
    for rel, info in manifest.items():
        p, q = src / rel, dest / rel
        if info is None:
            q.mkdir()
        else:
            if not ctypes.windll.kernel32.CopyFileW(str(p), str(q), True):
                raise ctypes.WinError()
            digest = _full_hash(q)
            if not digest or digest != _full_hash(p):
                raise ValueError(f"文件校验失败：{p}")
    if manifest != _manifest(src):
        raise ValueError("复制时源目录已变化，已停止切换。")


def migrate_with_junction(
    db: LineageDB, path_id: int, target_base_dir: str, dry_run: bool = True
) -> dict[str, Any]:
    item = db.get_path_by_id(path_id)
    if (
        not item
        or item["label"] == "system_core"
        or item["action_status"] != "none"
        or item["role"] == "migrated_target"
    ):
        return {"ok": False, "message": "该记录不存在、受保护或已处理。"}
    src = Path(item["path"])
    base = Path(target_base_dir.strip())
    dest = base / src.name
    backup = src.with_name(src.name + ".__migrate_bak__") if src.name else src
    switched = False
    renamed = False
    created = False
    size = item["size_bytes"]
    try:
        validate_path(src)
        validate_path(dest, destination=True)
        if dest.is_relative_to(src) or src.is_relative_to(dest) or dest.is_relative_to(backup):
            raise ValueError("源和目标不能相同或嵌套。")
        if os.path.lexists(dest) or os.path.lexists(backup):
            raise ValueError("目标或迁移备份已存在，请先核对。")
        if db.conn.execute("SELECT 1 FROM paths WHERE path=? COLLATE NOCASE", (str(dest),)).fetchone():
            raise ValueError("目标已有账本记录，请另选路径。")
        if any(Path(exe).is_relative_to(src) for _, exe in collect_running_process_paths()):
            raise ValueError("请先关闭正在运行的程序。")
        folder = src.is_dir()
        if not dry_run:
            manifest = _manifest(src)
            size = sum(v[0] for v in manifest.values() if v)
        if shutil.disk_usage(dest.anchor).free < size * 1.05:
            raise ValueError("目标盘可用空间不足。")
        if dry_run:
            return {
                "ok": True,
                "dry_run": True,
                "source": str(src),
                "target": str(dest),
                "size_human": format_bytes(size),
                "message": f"{src} → {dest}（约 {format_bytes(size)}）。逐文件校验后"
                + ("建立目录联接并回收备份。" if folder else "回收源文件。")
                + "请关闭相关应用并自行备份重要资料。",
            }
        base.mkdir(parents=True, exist_ok=True)
        validate_path(dest, destination=True)
        db.log_action(path_id, "migration_start", str(src), str(dest), size, "started", "开始复制与校验")
        created = True
        _copy_verified(src, dest, manifest)
        validate_path(src)
        if folder:
            src.rename(backup)
            renamed = True
            _winapi.CreateJunction(str(dest), str(src))
            if not src.is_junction() or not src.samefile(dest):
                raise ValueError("目录联接校验失败。")
        if _manifest(backup if folder else src) != manifest:
            raise ValueError("源数据在切换时变化，已保留源文件或备份，请核对。")
        switched = folder
        ok, note = send_to_recycle_bin(backup if folder else src)
        if not ok and not folder:
            raise ValueError(f"已完成复制，但源文件未回收。{note}")
        switched = True
        msg = f"已迁移至 {dest}。" + (note if ok else f"备份未回收，保留于 {backup}。{note}")
        with db.atomic():
            if folder:
                db.conn.execute(
                    """UPDATE paths SET is_reparse_point=1, size_bytes=0,
                    action_status='migrated', recommendation=?, sub_actions_json='[]' WHERE id=?""",
                    (msg, path_id),
                )
                db.upsert_path(
                    item["entity_id"],
                    str(dest),
                    "migrated_target",
                    size,
                    label=item["label"] if item["label"] in {"pending", "user_asset"} else "active_app",
                    recommendation="原位置通过联接指向此处，请保留。",
                    what_is_it=f"迁移自 {src}",
                    risk_level="caution",
                )
                for table in ("paths", "large_files"):
                    for row in db.conn.execute(f"SELECT id,path FROM {table}").fetchall():
                        old = Path(row["path"])
                        if src in old.parents:
                            db.conn.execute(
                                f"UPDATE {table} SET path=?,drive=? WHERE id=?",
                                (str(dest / old.relative_to(src)), dest.drive.upper(), row["id"]),
                            )
            else:
                db.conn.execute(
                    """UPDATE paths SET path=?, drive=?, size_bytes=?, action_status='migrated',
                    recommendation=? WHERE id=?""",
                    (str(dest), dest.drive.upper(), size, msg, path_id),
                )
                db.conn.execute(
                    "UPDATE large_files SET path=?,drive=? WHERE path=? COLLATE NOCASE",
                    (str(dest), dest.drive.upper(), str(src)),
                )
            db.increment_parent_size(str(src), -size)
            db.increment_parent_size(str(dest), size)
            db.set_meta("duplicate_groups", {})
            db.log_action(
                path_id,
                "migrate_junction" if folder else "migrate_file",
                str(src),
                str(dest),
                size,
                "ok" if ok else "partial",
                msg,
            )
            db.add_event(event_type="migration", path=str(src), advice=msg, entity_id=item["entity_id"])
        return {"ok": ok, "partial": not ok, "message": msg, "target": str(dest), "source": str(src)}
    except Exception as exc:
        note = str(exc)
        if switched:
            note += f" 文件位置已切换，请核对 {dest} 并重新扫描。"
        elif renamed:
            try:
                if src.is_junction() and src.samefile(dest):
                    src.rmdir()
                backup.rename(src)
                note += " 已恢复原目录。"
            except OSError:
                note += f" 请手动核对源备份 {backup}。"
        if created and dest.exists() and not switched:
            note += f" 已保留目标副本供核对：{dest}"
        if not dry_run:
            db.log_action(
                path_id, "migration", str(src), str(dest), size, "partial" if switched else "error", note
            )
        return {"ok": False, "partial": switched, "message": note}


def recycle_subpath(
    db: LineageDB, subpath: str, dry_run: bool = True, duplicate: bool = False
) -> dict[str, Any]:
    from .scanner import calc_dir_size_readonly

    p = Path(subpath)
    try:
        cleanup_guard(db, p, collect_running_process_paths())
        if duplicate:
            verify_duplicate(db, p)
        elif not is_cache_candidate(db, p):
            raise ValueError("当前路径不是已识别软件的缓存子目录。")
        size = calc_dir_size_readonly(p, None, None)[0] if p.is_dir() else p.stat().st_size
        if dry_run:
            return {
                "ok": True,
                "dry_run": True,
                "path": str(p),
                "size_human": format_bytes(size),
                "message": f"将移入回收站：{p}（{format_bytes(size)}）。请确认没有需要保留的数据。",
            }
        ok, msg = send_to_recycle_bin(p)
        if ok:
            with db.atomic():
                db.mark_removed(p, "recycled", msg)
                db.increment_parent_size(str(p), -size)
                db.add_event(event_type="recycle_subpath", path=str(p), advice=msg)
        db.log_action(None, "recycle_subpath", str(p), "RecycleBin", size, "ok" if ok else "error", msg)
        return {"ok": ok, "dry_run": False, "message": msg}
    except (OSError, ValueError) as exc:
        return {"ok": False, "message": str(exc)}
