from __future__ import annotations

import os
import subprocess
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .advisor import AdviceResult, advise_for_download
from .db import LineageDB
from .rules import match_builtin_rule
from .scanner import InstalledApp, collect_installed_apps, format_bytes, normalize_token


@dataclass
class PendingFile:
    path: Path
    size: int
    mtime: float
    stable_since: float


def read_zone_identifier_url(file_path: Path) -> str:
    """读取 Windows NTFS Zone.Identifier 备用数据流，提取下载来源网址。"""
    ads_path = f"{file_path}:Zone.Identifier"
    try:
        with open(ads_path, "r", encoding="utf-8", errors="ignore") as f:
            host_url = ""
            referrer_url = ""
            for line in f:
                line = line.strip()
                if line.startswith("HostUrl="):
                    host_url = line.split("=", 1)[1].strip()
                elif line.startswith("ReferrerUrl="):
                    referrer_url = line.split("=", 1)[1].strip()
            return host_url or referrer_url
    except OSError:
        return ""


def send_windows_toast(title: str, message: str) -> None:
    """尽量通过 PowerShell 触发轻量提示；失败时静默忽略，不影响主循环。"""
    safe_title = title.replace("'", "''")
    safe_msg = message.replace("'", "''").replace("\n", " ")[:220]
    ps_script = (
        "[Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, ContentType = WindowsRuntime] | Out-Null;"
        "$template = [Windows.UI.Notifications.ToastNotificationManager]::GetTemplateContent("
        "[Windows.UI.Notifications.ToastTemplateType]::ToastText02);"
        "$nodes = $template.GetElementsByTagName('text');"
        f"$nodes.Item(0).AppendChild($template.CreateTextNode('{safe_title}')) | Out-Null;"
        f"$nodes.Item(1).AppendChild($template.CreateTextNode('{safe_msg}')) | Out-Null;"
        "$toast = [Windows.UI.Notifications.ToastNotification]::new($template);"
        "$notifier = [Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier('DiskLineageAgent');"
        "$notifier.Show($toast);"
    )
    try:
        subprocess.run(
            ["powershell", "-NoProfile", "-WindowStyle", "Hidden", "-Command", ps_script],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=3,
            check=False,
        )
    except Exception:
        pass


def record_silent_pending_item(db: LineageDB, item_path: Path) -> None:
    """对于用户随手创建、用途尚不明确的文件/文件夹：0 Token 静默标为『待定』，不弹窗打扰。"""
    try:
        is_dir = item_path.is_dir()
        size_bytes = 0 if is_dir else item_path.stat().st_size
    except OSError:
        return

    entity_id = db.upsert_entity(
        canonical_key=f"pending:{normalize_token(item_path.name)}",
        name=item_path.name,
        kind="user_item",
        status="pending",
        install_drive=item_path.drive.upper(),
    )
    path_id = db.upsert_path(
        entity_id=entity_id,
        path=str(item_path),
        role="workspace_item",
        size_bytes=size_bytes,
        risk_level="caution",
        label="pending",
        what_is_it=f"新建{'文件夹' if is_dir else '文件'}: {item_path.name}",
        purpose="用户随手创建的本地文件或目录，用途暂不明确。",
        delete_impact="用途未知，已自动归入『待定』池保护，禁止批量误删。",
        evidence=f"哨兵捕获新建项（{item_path.parent.name}）→ 自动静默归入『待定』池保护",
        recommendation="已静默标记为待定，绝不自动清理；需要时可在 Web 控制台一键定位或改标。",
    )
    if size_bytes > 0:
        db.increment_parent_size(str(item_path), size_bytes)
    db.add_event(
        event_type="silent_pending_tagged",
        entity_id=entity_id,
        path=str(item_path),
        details={
            "path_id": path_id,
            "file_name": item_path.name,
            "is_dir": is_dir,
            "size_bytes": size_bytes,
            "size_human": format_bytes(size_bytes),
            "label": "pending",
        },
        advice="0 Token 静默归入『待定』池保护",
        used_llm=False,
    )
    print(f"[0-Token 静默待定] 已将新建项归入待定池保护: {item_path}")


def process_detected_file(
    db: LineageDB,
    cfg: dict[str, Any],
    file_path: Path,
    notify: bool = True,
) -> AdviceResult:
    """处理已稳定落盘的下载文件：提取来源 -> 写入线索库 -> 漏斗建议 -> 可选弹窗。"""
    stat_info = file_path.stat()
    size_bytes = stat_info.st_size
    source_url = read_zone_identifier_url(file_path)

    advice = advise_for_download(
        db=db,
        cfg=cfg,
        file_name=file_path.name,
        file_path=str(file_path),
        size_bytes=size_bytes,
        source_url=source_url,
    )

    ext = file_path.suffix.lower()
    if ext in {".exe", ".msi", ".msix"}:
        role = "installer"
        label = "installer"
        category_zh = "安装包"
        delete_impact = "若对应软件已安装完成，删掉安装包对已装软件零影响；仅未来离线重装时才需重新下载。"
    elif ext in {".gguf", ".safetensors", ".ckpt"}:
        role = "ai_model"
        label = "pending"
        category_zh = "AI 模型权重"
        delete_impact = "模型权重文件体积大、重新下载耗时长；请先确认是否正在被本地 AI 工具引用，建议优先迁移到数据盘。"
    elif ext in {".iso", ".img"}:
        role = "disk_image"
        label = "installer"
        category_zh = "系统/软件镜像"
        delete_impact = "系统或软件安装镜像，安装完成后一般不再需要，可移入回收站或归档到数据盘。"
    elif ext in {".zip", ".7z", ".rar", ".tar", ".gz"}:
        role = "archive"
        label = "installer"
        category_zh = "压缩归档包"
        delete_impact = "若内部内容已解压到别处，删除原压缩包不影响已解压文件；未解压请先确认或迁移到数据盘。"
    else:
        role = "download_artifact"
        label = "pending"
        category_zh = "下载大文件"
        delete_impact = "刚下载的大型文件，暂标为『待定』防误删，建议先定位确认用途后再迁移或清理。"

    canonical_key = f"dl:{normalize_token(advice.software_name or file_path.stem)}"

    entity_id = db.upsert_entity(
        canonical_key=canonical_key,
        name=advice.software_name or file_path.stem,
        kind="software" if role == "installer" else "artifact",
        status="downloaded",
        install_drive=file_path.drive.upper(),
        notes=advice.default_cache_hint,
    )
    path_id = db.upsert_path(
        entity_id=entity_id,
        path=str(file_path),
        role=role,
        size_bytes=size_bytes,
        risk_level=advice.risk_level,
        label=label,
        what_is_it=f"刚下载的{category_zh} · {advice.software_name or file_path.stem} ({ext or '文件'})",
        purpose=advice.default_cache_hint or "刚刚下载落盘的安装包或大型文件。",
        delete_impact=delete_impact,
        evidence=f"24h 哨兵实时捕获（位置: {file_path.parent}；来源: {source_url or '本地/未知'}）",
        recommendation=advice.migration_strategy,
    )
    if size_bytes >= 200 * 1024 * 1024:
        db.upsert_large_file(
            path=str(file_path),
            size_bytes=size_bytes,
            ext=ext,
            category=category_zh,
            advice=advice.migration_strategy,
        )
    if size_bytes > 0:
        db.increment_parent_size(str(file_path), size_bytes)
    db.add_event(
        event_type="download_detected",
        entity_id=entity_id,
        path=str(file_path),
        source_url=source_url,
        details={
            "path_id": path_id,
            "file_name": file_path.name,
            "category": category_zh,
            "label": label,
            "size_bytes": size_bytes,
            "size_human": format_bytes(size_bytes),
            "advice_source": advice.source,
            "migration_strategy": advice.migration_strategy,
        },
        advice=advice.summary,
        used_llm=advice.used_llm,
    )

    print("\n" + "=" * 68)
    print(f"[下载线索捕获] {file_path.name} ({format_bytes(size_bytes)})")
    if source_url:
        print(f"  下载来源: {source_url}")
    print(f"  文件路径: {file_path}")
    print(advice.summary)
    print("=" * 68)

    if notify and cfg.get("watch", {}).get("desktop_notify", True):
        send_windows_toast(f"存储管家建议: {advice.software_name}", advice.migration_strategy)

    return advice


def _check_registry_diff(
    db: LineageDB,
    prev_apps: dict[str, InstalledApp],
    notify: bool = True,
) -> dict[str, InstalledApp]:
    """0 Token 对比注册表已安装程序快照：捕捉新安装与已卸载软件，串联线索链。"""
    current_list = collect_installed_apps()
    current_apps = {a.canonical_key: a for a in current_list}

    # 新安装
    for key, app in current_apps.items():
        if key not in prev_apps:
            eid = db.upsert_entity(
                canonical_key=app.canonical_key,
                name=app.name,
                kind="software",
                publisher=app.publisher,
                version=app.version,
                status="active",
                install_drive=app.install_drive,
            )
            if app.install_location and Path(app.install_location).exists():
                db.upsert_path(
                    entity_id=eid,
                    path=app.install_location,
                    role="app_root",
                    size_bytes=0,
                    risk_level="caution",
                    label="active_app",
                    what_is_it=f"新安装软件「{app.name}」",
                    purpose=f"主程序目录（位于 {app.install_drive or '本机'}）。",
                    evidence="注册表哨兵检测到新软件安装完成",
                    recommendation="若刚使用下载目录中的安装包完成安装，现在可安全清理该安装包。",
                )
            rule = match_builtin_rule(app.name)
            advice_text = (
                f"检测到新安装软件「{app.name}」（位于 {app.install_drive or '未知盘'}）。"
                + (f" 预期缓存位置: {rule.default_cache_hint}；建议: {rule.migration_strategy}" if rule else " 建议留意其后续在 C 盘生成的缓存目录。")
            )
            db.add_event(
                event_type="software_installed",
                entity_id=eid,
                path=app.install_location,
                details={"name": app.name, "drive": app.install_drive, "version": app.version},
                advice=advice_text,
                used_llm=False,
            )
            print(f"\n[0-Token 安装联动] {advice_text}")
            if notify:
                send_windows_toast(f"检测到新安装: {app.name}", advice_text)

    # 已卸载
    for key, app in prev_apps.items():
        if key not in current_apps:
            leftovers = db.mark_entity_uninstalled(key)
            advice_text = (
                f"检测到软件「{app.name}」已卸载，账本中仍有 {len(leftovers)} 条关联残留路径，已自动标为「疑似卸载残留」。"
                if leftovers
                else f"检测到软件「{app.name}」已卸载，账本中未发现 C 盘关联残留。"
            )
            db.add_event(
                event_type="software_uninstalled",
                path=app.install_location,
                details={"name": app.name, "leftover_count": len(leftovers)},
                advice=advice_text,
                used_llm=False,
            )
            print(f"\n[0-Token 卸载联动] {advice_text}")
            if notify and leftovers:
                send_windows_toast(f"发现卸载残留: {app.name}", advice_text)

    return current_apps


def run_download_watcher(
    db: LineageDB,
    cfg: dict[str, Any],
    stop_event: threading.Event | None = None,
) -> None:
    """24 小时零 Token 三合一哨兵：下载建议 + 桌面/文档静默『待定』标注 + 注册表安装/卸载联动。"""
    watch_cfg = cfg.get("watch", {})
    download_dirs = [Path(d) for d in watch_cfg.get("directories", []) if Path(d).exists()]
    workspace_dirs = [Path(d) for d in watch_cfg.get("workspace_directories", []) if Path(d).exists()]
    if not download_dirs and not workspace_dirs:
        print("未找到有效的监听目录，请在 config.json 中配置。")
        return

    poll_interval = float(watch_cfg.get("poll_interval_seconds", 2.0))
    reg_interval = float(watch_cfg.get("registry_poll_interval_seconds", 15.0))
    debounce_seconds = float(watch_cfg.get("debounce_seconds", 5.0))
    min_large_bytes = int(watch_cfg.get("min_large_file_mb", 100)) * 1024 * 1024
    trigger_exts = {e.lower() for e in watch_cfg.get("trigger_extensions", [])}
    ignore_exts = {e.lower() for e in watch_cfg.get("ignore_extensions", [])}
    notify = bool(watch_cfg.get("desktop_notify", True))

    known_downloads: set[str] = set()
    for d in download_dirs:
        try:
            for entry in os.scandir(d):
                if entry.is_file(follow_symlinks=False):
                    known_downloads.add(entry.path.lower())
        except OSError:
            continue

    known_workspace: set[str] = set()
    for d in workspace_dirs:
        try:
            for entry in os.scandir(d):
                known_workspace.add(entry.path.lower())
        except OSError:
            continue

    reg_snapshot = {a.canonical_key: a for a in collect_installed_apps()}
    last_reg_check = time.monotonic()
    pending_downloads: dict[str, PendingFile] = {}

    print("🚀 24h 零 Token 全盘接管哨兵已启动（按 Ctrl+C 退出）")
    for d in download_dirs:
        print(f"   [下载监听] {d}")
    for d in workspace_dirs:
        print(f"   [静默待定] {d}")
    print(f"   [注册表联动] 已快照 {len(reg_snapshot)} 个已安装软件（每 {reg_interval:.0f}s 零 Token 核对安装/卸载）")

    try:
        while not (stop_event and stop_event.is_set()):
            now = time.monotonic()

            # 1. 下载目录监听（命中安装包/大文件给建议；其余普通文件静默待定）
            for d in download_dirs:
                try:
                    entries = list(os.scandir(d))
                except OSError:
                    continue
                for entry in entries:
                    if not entry.is_file(follow_symlinks=False):
                        continue
                    key = entry.path.lower()
                    if key in known_downloads:
                        continue
                    p = Path(entry.path)
                    ext = p.suffix.lower()
                    if ext in ignore_exts:
                        continue
                    try:
                        st = entry.stat(follow_symlinks=False)
                    except OSError:
                        continue

                    prev = pending_downloads.get(key)
                    if prev is None:
                        pending_downloads[key] = PendingFile(path=p, size=st.st_size, mtime=st.st_mtime, stable_since=now)
                    elif prev.size != st.st_size or prev.mtime != st.st_mtime:
                        prev.size = st.st_size
                        prev.mtime = st.st_mtime
                        prev.stable_since = now
                    elif now - prev.stable_since >= debounce_seconds:
                        known_downloads.add(key)
                        pending_downloads.pop(key, None)
                        if not p.exists():
                            continue
                        if ext in trigger_exts or st.st_size >= min_large_bytes:
                            process_detected_file(db, cfg, p, notify=notify)
                        else:
                            record_silent_pending_item(db, p)

            # 2. 桌面/文档目录监听：随手新建的项 0 Token 静默标为『待定』
            for d in workspace_dirs:
                try:
                    entries = list(os.scandir(d))
                except OSError:
                    continue
                for entry in entries:
                    key = entry.path.lower()
                    if key in known_workspace:
                        continue
                    p = Path(entry.path)
                    if p.suffix.lower() in ignore_exts or p.name.startswith("~$"):
                        known_workspace.add(key)
                        continue
                    known_workspace.add(key)
                    record_silent_pending_item(db, p)

            # 3. 周期性注册表安装/卸载联动
            if now - last_reg_check >= reg_interval:
                last_reg_check = now
                reg_snapshot = _check_registry_diff(db, reg_snapshot, notify=notify)

            for key in list(pending_downloads.keys()):
                if not pending_downloads[key].path.exists():
                    pending_downloads.pop(key, None)

            if stop_event:
                stop_event.wait(poll_interval)
            else:
                time.sleep(poll_interval)
    except KeyboardInterrupt:
        print("\n全盘接管哨兵已停止。")
