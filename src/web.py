from __future__ import annotations

import json
import os
import secrets
import socket
import subprocess
import sys
import threading
import time
import webbrowser
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlparse

from .advisor import deep_inspect_path
from .classify import CACHE_NAMES
from .config import (
    APP_VERSION,
    CONFIG_PATH,
    PROJECT_ROOT,
    RESOURCE_ROOT,
    is_self_protected_path,
    load_config,
)
from .db import LineageDB
from .dedup import scan_duplicate_large_files
from .executor import batch_recycle, migrate_with_junction, recycle_subpath
from .policy import normalize_label, validate_path
from .rules import LABEL_META
from .scanner import build_delete_impact, format_bytes, get_fixed_drives, run_full_scan
from .tray import Tray
from .watcher import run_download_watcher

STATIC_INDEX = RESOURCE_ROOT / "src" / "static" / "index.html"


class _SafeHTTPServer(ThreadingHTTPServer):
    allow_reuse_address = False
    daemon_threads = False

    def get_request(self):
        request, addr = super().get_request()
        request.settimeout(15)
        return request, addr


def _is_port_listening(host: str, port: int) -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.settimeout(0.2)
        return s.connect_ex((host, port)) == 0


def _safe_exists(path_str: str) -> bool:
    if not path_str:
        return False
    try:
        return Path(path_str).exists()
    except OSError:
        return True


def _english_item_copy(r: dict[str, Any]) -> tuple[str, str, str, str]:
    """Return clean English (what_is_it, purpose, delete_impact, recommendation) for EN UI mode."""
    label = r.get("label", "pending")
    path_str = str(r.get("path", ""))
    low = path_str.lower()
    name = Path(path_str).name or r.get("entity_name") or path_str

    if label == "system_core":
        if low.endswith("hiberfil.sys"):
            return (
                "Windows Hibernation File (hiberfil.sys)",
                "Stores RAM state during hibernation. Wastes space if you only use Shutdown/Sleep.",
                "Do NOT delete manually! Run `powercfg -h off` as Administrator to safely reclaim all space (Shutdown & Sleep stay unaffected).",
                "Run `powercfg -h off` in an elevated terminal if you don't use Hibernation.",
            )
        if low.endswith("pagefile.sys"):
            return (
                "Windows Virtual Memory Pagefile (pagefile.sys)",
                "Swap file used by Windows when physical RAM runs low.",
                "NEVER delete manually — can cause crashes or instability. Only move/resize via Windows System Properties.",
                "Keep protected or relocate to D: via Windows Advanced System Settings.",
            )
        return (
            f"Windows System Core ({name})",
            "Essential operating system files, updates, or runtime components.",
            "CRITICAL: Deleting manually can cause BSOD, boot failure, or broken Windows updates.",
            "Locked for protection. Use official Windows Disk Cleanup / DISM if needed.",
        )

    if label == "rebuildable_cache":
        if any(k in low for k in ("pip", "\\uv", "npm-cache", "pnpm", "yarn")):
            return (
                f"Package Manager Download Cache ({name})",
                "Cached copies of previously downloaded Python/Node packages.",
                "Safe to delete: Existing environments & projects keep working normally. Future installs simply re-download packages online.",
                "Safe to send to Recycle Bin, or migrate to D: if you reinstall packages offline often.",
            )
        if any(k in low for k in (".m2", ".nuget", ".gradle")):
            return (
                f"Build Dependency Cache ({name})",
                "Local Maven/Gradle/NuGet dependency cache used when compiling Java/.NET projects.",
                "Safe if you aren't building Java/.NET projects recently. Next build will automatically re-download dependencies online.",
                "Send to Recycle Bin if not actively coding in IDEA/VS, or migrate to D: for frequent builds.",
            )
        return (
            f"Rebuildable Cache ({name})",
            "Temporary or regenerable cache files created to speed up app loading.",
            "Low risk: No personal data or accounts are lost. The app will rebuild this cache automatically on next launch.",
            "Safe to send to Recycle Bin or migrate to a data drive.",
        )

    if label == "installer":
        return (
            f"Installer / Downloaded Archive ({name})",
            "Downloaded setup executable or large archive file.",
            "Zero impact on already-installed apps. You only need to re-download if reinstalling offline later.",
            "If the software is already installed, safely send to Recycle Bin or move to D:.",
        )

    if label == "orphan_residue":
        return (
            f"Suspected Uninstalled App Residue ({name})",
            "Leftover folder associated with an uninstalled application.",
            "Low-medium risk: Usually safe to remove once you verify no personal exports/saves remain inside.",
            "Inspect inside, then safely send to Recycle Bin.",
        )

    if label == "user_asset":
        return (
            f"User Personal Asset ({name})",
            "Personal documents, notes, projects, or media files.",
            "HIGH RISK: Irreplaceable personal data. Locked from batch cleanup.",
            "Protected. Keep or move manually if needed.",
        )

    if label == "pending":
        return (
            f"Pending Review ({name})",
            "Unclassified or ad-hoc user item protected under Presumption of Innocence.",
            "Unknown risk: Protected from accidental deletion until you review and relabel it.",
            "Click Deep Inspect to review contents, then relabel as User Asset or Rebuildable Cache.",
        )

    return (
        f"Active App / Runtime Environment ({name})",
        "Executable binaries, runtimes, or active application configuration.",
        "HIGH RISK: Deleting the whole folder will break the app or lose settings. Only clean detected redundant versions or sub-caches below.",
        "Do NOT delete the whole folder. Use Migrate to D: or clean specific sub-items below.",
    )


def create_server(host: str = "127.0.0.1", port: int = 8765) -> ThreadingHTTPServer:
    if host not in {"127.0.0.1", "localhost"}:
        raise ValueError("控制台仅支持本机访问。")
    token = secrets.token_urlsafe(32)
    plans = {}
    db_lock = threading.Lock()
    cancel = threading.Event()
    db = LineageDB()
    cfg = load_config()
    scan_state_lock = threading.Lock()
    scan_state: dict[str, Any] = {
        "running": False,
        "mode": "",
        "stage": "",
        "percent": 0,
        "detail": "",
        "started_at": 0.0,
        "elapsed_sec": 0.0,
        "error": "",
        "last_result": None,
    }

    watcher_lock = threading.Lock()
    runtime_llm_key: dict[str, str] = {"api_key": ""}
    watcher_state: dict[str, Any] = {
        "running": False,
        "stop_event": None,
        "thread": None,
        "started_at": "",
        "started_epoch": 0.0,
    }

    def toggle_watcher() -> dict[str, Any]:
        with watcher_lock:
            if watcher_state["running"]:
                ev = watcher_state.get("stop_event")
                if ev:
                    ev.set()
                watcher_state["running"] = False
                watcher_state["started_at"] = ""
                watcher_state["started_epoch"] = 0.0
                return {"ok": True, "running": False, "message": "24h 守护哨兵已暂停"}

            ev = threading.Event()
            live_cfg = load_config()
            live_cfg.setdefault("llm", {})["api_key"] = runtime_llm_key["api_key"]
            watcher_state["config"] = live_cfg

            def _watch_worker() -> None:
                wdb = LineageDB()
                try:
                    run_download_watcher(wdb, live_cfg, stop_event=ev)
                finally:
                    wdb.close()
                    with watcher_lock:
                        if watcher_state["stop_event"] is ev:
                            watcher_state["running"] = False
                            watcher_state["started_epoch"] = 0.0

            t = threading.Thread(target=_watch_worker, daemon=True)
            t.start()
            watcher_state["running"] = True
            watcher_state["stop_event"] = ev
            watcher_state["thread"] = t
            watcher_state["started_at"] = time.strftime("%H:%M:%S")
            watcher_state["started_epoch"] = time.time()
            return {
                "ok": True,
                "running": True,
                "started_at": watcher_state["started_at"],
                "started_epoch": watcher_state["started_epoch"],
                "message": "24h 守护哨兵已启动",
            }

    def start_background_scan(mode: str, min_mb=30) -> bool:
        with scan_state_lock:
            if scan_state["running"]:
                return False
            cancel.clear()
            scan_state.update(
                {
                    "running": True,
                    "mode": mode,
                    "stage": "启动中",
                    "percent": 1,
                    "detail": "正在初始化全盘只读扫描...",
                    "started_at": time.monotonic(),
                    "elapsed_sec": 0.0,
                    "error": "",
                    "last_result": None,
                }
            )

        def _worker() -> None:
            worker_db = None
            try:
                worker_db = LineageDB()

                def _cb(stage: str, cur: int, tot: int, detail: str) -> None:
                    with scan_state_lock:
                        scan_state["stage"] = stage
                        scan_state["percent"] = int(cur)
                        scan_state["detail"] = detail
                        scan_state["elapsed_sec"] = round(time.monotonic() - scan_state["started_at"], 1)

                if mode == "dedup":

                    def progress(stage, cur, tot, detail):
                        if cancel.is_set():
                            raise InterruptedError("查重已取消，保留上次完成的结果。")
                        _cb(stage, cur, tot, detail)

                    res = scan_duplicate_large_files(worker_db, min_size_mb=min_mb, progress=progress)
                else:
                    res = run_full_scan(worker_db, cfg, mode=mode, progress_cb=_cb)
                with scan_state_lock:
                    scan_state["running"] = False
                    scan_state["percent"] = 100
                    scan_state["stage"] = "完成"
                    scan_state["elapsed_sec"] = round(time.monotonic() - scan_state["started_at"], 1)
                    scan_state["last_result"] = {
                        "mode": mode,
                        "installed_apps_count": res.get("installed_apps_count", 0),
                        "findings_count": len(res.get("findings", [])),
                        "large_files_count": res.get("large_files_count", 0),
                        "report_path": res.get("report_path", ""),
                    }
            except Exception as exc:
                with scan_state_lock:
                    scan_state["running"] = False
                    scan_state["error"] = str(exc)
                    scan_state["stage"] = "失败"
            finally:
                if worker_db:
                    worker_db.close()

        threading.Thread(target=_worker, daemon=False).start()
        return True

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, fmt: str, *args: Any) -> None:
            return

        def _send_json(self, data: Any, status: int = HTTPStatus.OK) -> None:
            raw = json.dumps(data, ensure_ascii=False).encode("utf-8")
            self.send_response(status)
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def _send_html(self, html_bytes: bytes) -> None:
            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header(
                "Content-Security-Policy",
                "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; frame-ancestors 'none'",
            )
            self.send_header("Content-Length", str(len(html_bytes)))
            self.end_headers()
            self.wfile.write(html_bytes)

        def _local(self):
            return self.headers.get("Host") in {
                f"{h}:{server.server_port}" for h in ("localhost", "127.0.0.1")
            }

        def do_GET(self) -> None:
            if not self._local():
                self._send_json({"ok": False}, 403)
                return
            parsed = urlparse(self.path)
            if parsed.path in ("/", "/index.html"):
                self._send_html(STATIC_INDEX.read_bytes().replace(b"__DLA_SESSION__", token.encode()))
                return

            if parsed.path == "/api/ping":
                self._send_json({"ok": True, "version": APP_VERSION})
                return

            if parsed.path == "/api/software":
                with db_lock:
                    apps = db.software_map()
                self._send_json({"apps": apps})
                return

            if parsed.path == "/api/overview":
                with db_lock:
                    stats = db.get_summary_stats()
                    changes = db.get_meta("space_changes", {})
                    history = db.get_meta("space_history", [])
                    label_counts = db.list_label_counts()
                    reconciliation = db.get_meta("reconciliation", {})
                    blackholes = db.get_meta("blackholes", [])
                    baseline_status = db.get_meta("baseline_status", {"completed": False})
                    duplicates = db.get_meta(
                        "duplicate_groups", {"group_count": 0, "total_wasted_human": "0 B", "groups": []}
                    )
                    large_files = db.list_large_files(limit=500)
                for lf in large_files:
                    lf["size_human"] = format_bytes(int(lf.get("size_bytes") or 0))
                drives = get_fixed_drives()
                for d in drives:
                    d["total_human"] = format_bytes(d["total"])
                    d["used_human"] = format_bytes(d["used"])
                    d["free_human"] = format_bytes(d["free"])
                for lbl, info in label_counts.items():
                    info["total_human"] = format_bytes(info["total_bytes"])
                self._send_json(
                    {
                        "drives": drives,
                        "stats": stats,
                        "changes": changes,
                        "history": history,
                        "label_meta": LABEL_META,
                        "label_counts": label_counts,
                        "reconciliation": reconciliation,
                        "blackholes": blackholes,
                        "baseline_status": baseline_status,
                        "duplicates": duplicates,
                        "large_files": large_files,
                    }
                )
                return

            if parsed.path == "/api/settings/llm":
                live_cfg = load_config()
                llm = live_cfg.get("llm", {})
                key_env = llm.get("api_key_env", "DASHSCOPE_API_KEY")
                has_key = bool(
                    runtime_llm_key["api_key"]
                    or os.environ.get(key_env, "").strip()
                    or llm.get("api_key", "").strip()
                )
                self._send_json(
                    {
                        "enabled": bool(llm.get("enabled", False)),
                        "auto_download": llm.get("auto_download") is True,
                        "api_base": llm.get("api_base", "https://dashscope.aliyuncs.com/compatible-mode/v1"),
                        "model": llm.get("model", "qwen-plus"),
                        "api_key_env": key_env,
                        "has_key": has_key,
                    }
                )
                return

            if parsed.path == "/api/watcher/status":
                with watcher_lock:
                    running = bool(watcher_state["running"])
                    ep = float(watcher_state.get("started_epoch") or 0.0)
                    elapsed = max(0, int(time.time() - ep)) if (running and ep > 0) else 0
                    started_at = watcher_state.get("started_at", "")
                with db_lock:
                    latest_ev = db.get_latest_watcher_event()
                latest_payload = None
                if latest_ev:
                    try:
                        det = json.loads(latest_ev.get("details_json") or "{}")
                    except json.JSONDecodeError:
                        det = {}
                    latest_payload = {
                        "id": latest_ev["id"],
                        "event_type": latest_ev["event_type"],
                        "path": latest_ev.get("path", ""),
                        "path_id": det.get("path_id"),
                        "file_name": det.get("file_name") or Path(latest_ev.get("path", "")).name,
                        "size_human": det.get("size_human", ""),
                        "migration_strategy": det.get("migration_strategy", ""),
                        "advice": latest_ev.get("advice", ""),
                        "created_at": latest_ev.get("created_at", ""),
                    }
                self._send_json(
                    {
                        "running": running,
                        "auto_download": bool(
                            watcher_state.get("config", {}).get("llm", {}).get("auto_download")
                        ),
                        "started_at": started_at,
                        "elapsed_seconds": elapsed,
                        "latest_event_id": latest_payload["id"] if latest_payload else 0,
                        "latest_event": latest_payload,
                    }
                )
                return

            if parsed.path == "/api/scan/status":
                with scan_state_lock:
                    st = dict(scan_state)
                    if st["running"] and st["started_at"]:
                        st["elapsed_sec"] = round(time.monotonic() - st["started_at"], 1)
                self._send_json(st)
                return

            if parsed.path == "/api/paths":
                qs = parse_qs(parsed.query)
                label = qs.get("label", ["all"])[0]
                drive = qs.get("drive", ["all"])[0]
                search = qs.get("q", [""])[0].strip()
                lang = qs.get("lang", ["zh"])[0].strip().lower()
                with db_lock:
                    rows = db.list_paths_filtered(label=label, drive=drive, search=search, limit=1000)
                for r in rows:
                    r["size_human"] = format_bytes(int(r.get("size_bytes") or 0))
                    old_label = r["label"]
                    r["label"] = normalize_label(Path(r["path"]), old_label, r["user_confirmed"])
                    if old_label != r["label"]:
                        r["recommendation"] = "旧版记录，已按保守规则保护。请重新扫描。"
                        r["delete_impact"] = ""
                    meta = LABEL_META.get(r["label"], {})
                    r["label_zh"] = meta.get("zh", r["label"])
                    r["label_color"] = meta.get("color", "#64748b")
                    is_self = is_self_protected_path(r.get("path", ""))
                    r["cleanup_allowed"] = (
                        bool(meta.get("cleanup_allowed", False))
                        and not bool(r.get("is_reparse_point"))
                        and not is_self
                        and r["action_status"] == "none"
                        and r["role"] != "migrated_target"
                    )
                    if is_self:
                        r["delete_impact"] = (
                            "受保护项：这是正在运行的 DiskLineageAgent 工具自身或线索数据库，已自动锁定禁止误删。"
                        )
                        r["recommendation"] = "请保留当前程序自身，无需清理。"
                    elif not r.get("delete_impact"):
                        r["delete_impact"] = build_delete_impact(
                            r["label"], r["path"], r.get("what_is_it") or ""
                        )
                    try:
                        raw_subs = json.loads(r.get("sub_actions_json") or "[]")
                    except json.JSONDecodeError:
                        raw_subs = []
                    # 仅保留磁盘上仍存在的子项（清理后刷新立即消失）
                    live_subs = [
                        s
                        for s in raw_subs
                        if r["label"] == "active_app"
                        and s.get("kind") == "sub_cache"
                        and s.get("name", "").lower() in CACHE_NAMES
                        and _safe_exists(s.get("path", ""))
                    ]
                    if lang == "en":
                        w_en, p_en, imp_en, rec_en = _english_item_copy(r)
                        r["what_is_it"] = w_en
                        r["purpose"] = p_en
                        r["delete_impact"] = imp_en
                        r["recommendation"] = rec_en
                        r["evidence"] = (
                            f"Drive {r.get('drive', '?')} · Role: {r.get('role', 'item')} · "
                            f"{'Protected system/active evidence' if not r['cleanup_allowed'] else 'Verified cleanable candidate'}"
                        )
                        for s in live_subs:
                            s["kind_zh"] = (
                                "Redundant Version"
                                if s.get("kind") == "redundant_version"
                                else "Rebuildable Sub-Cache"
                            )
                            s["impact"] = (
                                "Unreferenced older/redundant version; safe to recycle unless a legacy project hardcodes this exact path."
                                if s.get("kind") == "redundant_version"
                                else "Low risk: Only clears internal cache/shader/log subfolder; rebuilt automatically on next launch."
                            )
                    r["sub_actions"] = live_subs
                self._send_json({"items": rows})
                return

            if parsed.path == "/api/browse":
                qs = parse_qs(parsed.query)
                req_path = qs.get("path", [""])[0].strip()
                proj_resolved = PROJECT_ROOT.resolve()
                if not req_path:
                    drives = get_fixed_drives()
                    items = []
                    for d in drives:
                        items.append(
                            {
                                "name": f"本地磁盘 ({d['drive']})",
                                "path": d["root"],
                                "is_drive": True,
                                "free_human": format_bytes(d["free"]),
                                "recommended": d["drive"] != "C:",
                                "disabled": False,
                            }
                        )
                    self._send_json({"ok": True, "current": "", "parent": "", "items": items})
                    return

                cur = Path(req_path)
                if not cur.exists() or not cur.is_dir():
                    self._send_json({"ok": False, "message": f"目录不存在或无法访问: {req_path}"})
                    return

                parent_str = ""
                if cur.parent != cur:
                    parent_str = str(cur.parent)

                items = []
                try:
                    for entry in sorted(os.scandir(cur), key=lambda e: e.name.lower()):
                        if not entry.is_dir(follow_symlinks=False):
                            continue
                        low = entry.name.lower()
                        if low.startswith("$") or low in {
                            "system volume information",
                            "recovery",
                            "config.msi",
                        }:
                            continue
                        ep = Path(entry.path)
                        is_proj = False
                        try:
                            ep_res = ep.resolve()
                            is_proj = ep_res == proj_resolved or proj_resolved in ep_res.parents
                        except OSError:
                            pass
                        items.append(
                            {
                                "name": entry.name,
                                "path": str(ep),
                                "is_drive": False,
                                "disabled": is_proj,
                                "note": "项目代码目录(不可作为迁移目标)" if is_proj else "",
                            }
                        )
                except OSError as exc:
                    self._send_json({"ok": False, "message": f"无法读取目录: {exc}"})
                    return

                self._send_json({"ok": True, "current": str(cur), "parent": parent_str, "items": items})
                return

            if parsed.path == "/api/events":
                with db_lock:
                    events = db.list_recent_events(limit=40)
                    actions = db.list_action_logs(limit=40)
                for a in actions:
                    a["size_human"] = format_bytes(int(a.get("size_bytes") or 0))
                self._send_json({"events": events, "actions": actions})
                return

            self._send_json({"error": "Not Found"}, status=HTTPStatus.NOT_FOUND)

        def do_POST(self) -> None:
            parsed = urlparse(self.path)
            if not self._local() or self.headers.get("X-DLA-Session") != token:
                self._send_json({"ok": False, "message": "会话已过期，请刷新页面。"}, 403)
                return
            try:
                length = int(self.headers.get("Content-Length", "0"))
                if not 0 <= length <= 131072:
                    raise ValueError("请求长度不正确")
                body = json.loads(self.rfile.read(length)) if length else {}
                if not isinstance(body, dict):
                    raise ValueError("请求格式错误")
                if parsed.path in {"/api/cleanup", "/api/migrate", "/api/recycle_subpath"}:
                    with db_lock:
                        self._plan(parsed.path, body)
                    return
                self._post(parsed, body)
            except (ValueError, TypeError, KeyError, OSError, AttributeError) as exc:
                self._send_json({"ok": False, "message": str(exc)}, 400)

        def _plan(self, route, body):
            dry = body.pop("dry_run", True)
            key = body.pop("plan", "")
            if type(dry) is not bool:
                raise ValueError("请明确指定是否预览")
            if scan_state["running"]:
                raise ValueError("请等扫描或查重完成后再操作。")
            approved = None
            if route == "/api/cleanup":
                ids = sorted(set(map(int, body["path_ids"])))
                rows = db.get_paths_by_ids(ids)
                if not ids or len(rows) != len(ids):
                    raise ValueError("记录已变更，请刷新。")
                targets = [Path(r["path"]) for r in rows]
                operation = lambda: batch_recycle(db, ids, dry_run=dry, approved=approved)
            elif route == "/api/migrate":
                pid = int(body["path_id"])
                rows = [db.get_path_by_id(pid)]
                if not rows[0]:
                    raise ValueError("记录不存在。")
                targets = [Path(rows[0]["path"])]
                operation = lambda: migrate_with_junction(db, pid, body["target_base_dir"], dry_run=dry)
            else:
                rows = []
                targets = [Path(body["path"])]
                operation = lambda: recycle_subpath(
                    db, body["path"], dry_run=dry, duplicate=body.get("duplicate") is True
                )
            state = []
            for p in targets:
                try:
                    validate_path(p)
                    st = p.stat()
                except (ValueError, OSError):
                    if route != "/api/cleanup":
                        raise
                    state.append((str(p), "blocked"))
                    continue
                state.append((str(p), st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns))
            state.extend((r["id"], r["label"], r["action_status"]) for r in rows)
            now = time.monotonic()
            for expired in [k for k, v in plans.items() if v[0] <= now]:
                plans.pop(expired)
            if not dry:
                plan = plans.pop(key, None)
                if not plan or plan[1:4] != (route, body, state):
                    raise ValueError("预览已过期或文件发生变化，请重新预览。")
                approved = plan[4]
            result = operation()
            if dry and (result.get("ok") or result.get("eligible_or_done")):
                if len(plans) >= 100:
                    plans.pop(next(iter(plans)))
                key = secrets.token_urlsafe(24)
                approved = {r["id"] for r in result.get("results", []) if r["status"] == "preview_ok"}
                plans[key] = (time.monotonic() + 300, route, body, state, approved)
                result["plan"] = key
            self._send_json(result)

        def _post(self, parsed, body):

            if parsed.path == "/api/label":
                path_id = int(body.get("path_id", 0))
                new_label = str(body.get("label", ""))
                if new_label not in LABEL_META:
                    self._send_json({"ok": False, "message": "无效的标注类型"}, status=HTTPStatus.BAD_REQUEST)
                    return
                with db_lock:
                    ok = db.update_path_label(path_id, new_label, user_confirmed=True)
                    if ok:
                        item = db.get_path_by_id(path_id)
                        db.add_event(
                            event_type="user_relabeled",
                            entity_id=item["entity_id"] if item else None,
                            path=item["path"] if item else "",
                            details={"new_label": new_label},
                            advice=f"人工改标为「{LABEL_META[new_label]['zh']}」（已锁定防覆盖）",
                            used_llm=False,
                        )
                self._send_json({"ok": ok})
                return

            if parsed.path == "/api/recycle_bin":
                subprocess.Popen(["explorer.exe", "shell:RecycleBinFolder"])
                self._send_json({"ok": True})
                return

            if parsed.path == "/api/reveal":
                req_path = str(body.get("path", "")).strip()
                path_id = int(body.get("path_id", 0) or 0)
                if not req_path and path_id:
                    with db_lock:
                        item = db.get_path_by_id(path_id)
                    if item:
                        req_path = str(item.get("path", ""))
                if not req_path:
                    self._send_json({"ok": False, "message": "未提供目标路径"})
                    return
                target = Path(req_path)
                try:
                    if target.exists():
                        subprocess.Popen(["explorer.exe", f"/select,{target}"])
                        self._send_json({"ok": True, "message": f"已在资源管理器中定位: {target}"})
                    elif target.parent.exists():
                        subprocess.Popen(["explorer.exe", str(target.parent)])
                        self._send_json(
                            {
                                "ok": True,
                                "message": f"原文件已移动或清理，已为你打开上级目录: {target.parent}",
                            }
                        )
                    else:
                        self._send_json({"ok": False, "message": f"路径不存在: {target}"})
                except OSError as exc:
                    self._send_json({"ok": False, "message": f"打开资源管理器失败: {exc}"})
                return

            if parsed.path == "/api/mkdir":
                parent_dir = str(body.get("parent", "")).strip()
                folder_name = str(body.get("name", "")).strip()
                if not parent_dir or not folder_name or any(ch in folder_name for ch in '\\/:*?"<>|'):
                    self._send_json({"ok": False, "message": "文件夹名称不合法"})
                    return
                new_dir = Path(parent_dir) / folder_name
                validate_path(new_dir, destination=True)
                try:
                    proj_resolved = PROJECT_ROOT.resolve()
                    nd_res = new_dir.resolve()
                    if nd_res == proj_resolved or proj_resolved in nd_res.parents:
                        self._send_json(
                            {"ok": False, "message": f"不能在项目自身目录 ({PROJECT_ROOT}) 内创建迁移文件夹"}
                        )
                        return
                    new_dir.mkdir(parents=True, exist_ok=True)
                    self._send_json({"ok": True, "path": str(new_dir)})
                except OSError as exc:
                    self._send_json({"ok": False, "message": f"创建失败: {exc}"})
                return

            if parsed.path == "/api/inspect":
                path_id = int(body.get("path_id", 0))
                live_cfg = load_config()
                if runtime_llm_key["api_key"]:
                    live_cfg.setdefault("llm", {})["api_key"] = runtime_llm_key["api_key"]
                inspect_db = LineageDB()
                try:
                    res = deep_inspect_path(inspect_db, live_cfg, path_id)
                finally:
                    inspect_db.close()
                self._send_json(res)
                return

            if parsed.path == "/api/settings/llm":
                live_cfg = load_config()
                llm = live_cfg.setdefault("llm", {})
                llm["enabled"] = body.get("enabled") is True
                llm["auto_download"] = body.get("auto_download") is True
                old_base = llm.get("api_base", "")
                llm["api_base"] = str(body.get("api_base", llm.get("api_base", ""))).strip()
                llm["model"] = str(body.get("model", llm.get("model", ""))).strip()
                endpoint = urlparse(llm["api_base"])
                if (
                    not endpoint.hostname
                    or endpoint.username
                    or endpoint.password
                    or (
                        endpoint.scheme != "https"
                        and not (
                            endpoint.scheme == "http"
                            and endpoint.hostname in {"localhost", "127.0.0.1", "::1"}
                        )
                    )
                ):
                    raise ValueError("云端接口请使用 HTTPS，本地服务请使用回环地址。")
                if old_base != llm["api_base"]:
                    runtime_llm_key["api_key"] = ""
                    llm["api_key_env"] = ""
                # 密钥仅暂存在当前进程内存中，不写入 config.json，防止误上传 GitHub
                new_key = str(body.get("api_key", "")).strip()
                if new_key:
                    runtime_llm_key["api_key"] = new_key
                elif body.get("clear_key"):
                    runtime_llm_key["api_key"] = ""
                llm.pop("api_key", None)
                if not llm["enabled"]:
                    llm["auto_download"] = False
                    runtime_llm_key["api_key"] = ""
                temp = CONFIG_PATH.with_suffix(".json.tmp")
                with db_lock:
                    temp.write_text(
                        json.dumps(live_cfg, ensure_ascii=False, indent=2) + "\n", encoding="utf8"
                    )
                    temp.replace(CONFIG_PATH)
                cfg["llm"] = llm
                with watcher_lock:
                    live = watcher_state.get("config")
                    if live:
                        live["llm"] = dict(llm, api_key=runtime_llm_key["api_key"])
                self._send_json(
                    {
                        "ok": True,
                        "message": "AI 配置已保存（API Key 仅保存在本次运行内存中，绝不写入本地配置文件）",
                    }
                )
                return

            if parsed.path == "/api/dedup":
                min_mb = int(body.get("min_size_mb", 30) or 30)
                with db_lock:
                    started = start_background_scan("dedup", min_mb)
                self._send_json({"ok": True, "started": started})
                return

            if parsed.path == "/api/cancel":
                if scan_state["mode"] == "dedup":
                    cancel.set()
                self._send_json({"ok": True})
                return

            if parsed.path == "/api/shutdown":
                with watcher_lock:
                    ev = watcher_state.get("stop_event")
                    if ev:
                        ev.set()
                    watcher_state["running"] = False
                self._send_json({"ok": True, "message": "正在安全停止后台哨兵与本地服务..."})
                threading.Timer(0.3, server.shutdown).start()
                return

            if parsed.path == "/api/watcher/toggle":
                self._send_json(toggle_watcher())
                return

            if parsed.path == "/api/scan":
                mode = str(body.get("mode", "quick"))
                if mode not in ("quick", "full"):
                    mode = "quick"
                with db_lock:
                    started = start_background_scan(mode)
                self._send_json({"ok": True, "started": started, "mode": mode})
                return

            self._send_json({"error": "Not Found"}, status=HTTPStatus.NOT_FOUND)

    try:
        server = _SafeHTTPServer((host, port), Handler)
    except OSError:
        db.close()
        raise

    def stop_workers():
        cancel.set()
        with watcher_lock:
            if watcher_state.get("stop_event"):
                watcher_state["stop_event"].set()

    server.stop_workers = stop_workers
    server._lineage_db = db  # type: ignore[attr-defined]
    return server


def run_web_console(host: str = "127.0.0.1", port: int = 8765, open_browser: bool = True) -> None:
    if host not in {"127.0.0.1", "localhost"}:
        raise ValueError("请在配置中将监听地址设为 127.0.0.1。")
    server = None
    actual_port = port
    for candidate in range(port, port + 20):
        if _is_port_listening(host, candidate):
            continue
        try:
            server = create_server(host=host, port=candidate)
            actual_port = candidate
            break
        except OSError:
            continue
    if server is None:
        raise RuntimeError(f"端口 {port}~{port + 19} 均被占用，请通过 --port 指定其他端口。")

    url = f"http://{host}:{actual_port}"
    print("=" * 64)
    print(f"🌐 Disk Lineage Agent v{APP_VERSION} 本地控制台已启动: {url}")
    print("   关闭网页后服务仍运行，请使用网页或托盘菜单退出。")
    print("   关闭此窗口或按 Ctrl+C 会立即停止本地服务，网页按钮将断开连接。")
    print("=" * 64, flush=True)
    tray = None
    if open_browser:
        tray = Tray(url, server.shutdown)
        tray.start(hide=getattr(sys, "frozen", False) and len(sys.argv) == 1)
        try:
            os.startfile(url)
        except Exception:
            webbrowser.open(url)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nWeb 控制台已停止。")
    finally:
        server.stop_workers()
        if tray:
            tray.close()
        server.server_close()
        server._lineage_db.close()  # type: ignore[attr-defined]
