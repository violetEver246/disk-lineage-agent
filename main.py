from __future__ import annotations

import argparse
import sys
from pathlib import Path

from src.config import DB_PATH, load_config
from src.db import LineageDB
from src.rules import LABEL_META
from src.scanner import format_bytes, run_full_scan
from src.watcher import process_detected_file, run_download_watcher
from src.web import run_web_console


def cmd_scan(args: argparse.Namespace) -> None:
    cfg = load_config()
    db = LineageDB()
    mode = "full" if getattr(args, "full", False) else "quick"
    try:
        if mode == "full":
            print("正在执行【完整扫描】（多线程无截断，统计可访问目录，耗时取决于磁盘与文件数量）...")
        else:
            print("正在执行全盘快速扫描与跨盘证据关联（0 Token，不会修改或删除任何文件）...")

        def on_progress(stage: str, cur: int, tot: int, detail: str) -> None:
            print(f"  [{cur:3d}%] {stage}: {detail}", flush=True)

        result = run_full_scan(db, cfg, mode=mode, progress_cb=on_progress)

        print("\n=== 1. 全盘容量与空间对账概况 ===")
        recon = result.get("reconciliation", {})
        for d in result["drives"]:
            r = recon.get(d["drive"], {})
            acct_str = (
                f" | 已归因 {r.get('accounted_human', '-')} ({r.get('accounted_pct', 0)}%)" if r else ""
            )
            print(
                f"  {d['drive']}  总计 {format_bytes(d['total']):>10} | "
                f"已用 {format_bytes(d['used']):>10} ({d['used_pct']}%) | "
                f"剩余 {format_bytes(d['free']):>10}{acct_str}"
            )

        print(
            f"\n=== 2. 已索引全盘注册表软件: {result['installed_apps_count']} 个 | 超大单文件(>200MB): {result.get('large_files_count', 0)} 个 ==="
        )
        print("\n=== 3. C 盘占用 Top 大户与跨盘归因（前 15 项）===")
        for item in result["findings"][:15]:
            lbl = LABEL_META.get(item["label"], {}).get("zh", item["label"])
            print(f"  [{lbl:<8}] {item['size_human']:>10}  {item['path']}")
            print(f"      用途: {item['what_is_it']} — {item['purpose']}")
            if item["evidence"]:
                print(f"      线索: {item['evidence']}")
            print(f"      建议: {item['recommendation']}")

        stats = db.get_summary_stats()
        print(f"\n✅ 扫描完成！线索数据库已更新: {DB_PATH}")
        print(
            f"   账本统计: 实体 {stats['entities']} | 路径 {stats['paths']} | "
            f"待定池 {stats['pending']} | 事件 {stats['events']} | 沉淀规则 {stats['rules']}"
        )
        print(f"📄 完整 Markdown 诊断报告: {result['report_path']}")
    finally:
        db.close()


def cmd_watch(args: argparse.Namespace) -> None:
    cfg = load_config()
    db = LineageDB()
    try:
        if args.simulate:
            target = Path(args.simulate)
            if not target.exists():
                print(f"文件不存在: {target}")
                return
            process_detected_file(db, cfg, target, notify=not args.no_notify)
            return
        run_download_watcher(db, cfg)
    finally:
        db.close()


def cmd_web(args: argparse.Namespace) -> None:
    cfg = load_config()
    web_cfg = cfg.get("web", {})
    host = args.host or web_cfg.get("host", "127.0.0.1")
    port = args.port or int(web_cfg.get("port", 8765))
    run_web_console(host=host, port=port, open_browser=not args.no_browser)


def cmd_query(args: argparse.Namespace) -> None:
    load_config()
    db = LineageDB()
    try:
        if args.keyword:
            rows = db.search_lineage(args.keyword)
            if not rows:
                print(f"未找到与「{args.keyword}」相关的线索记录。")
                return
            print(f"=== 线索链检索: {args.keyword}（共 {len(rows)} 条）===")
            for r in rows:
                size_str = format_bytes(r["size_bytes"] or 0) if r["size_bytes"] else "-"
                lbl = LABEL_META.get(r["label"], {}).get("zh", r["label"])
                print(f"  [{lbl}] {r['name']} | {size_str} | {r['path']}")
                if r["what_is_it"]:
                    print(f"      用途: {r['what_is_it']} — {r['purpose']}")
                if r["evidence"]:
                    print(f"      线索: {r['evidence']}")
                if r["recommendation"]:
                    print(f"      建议: {r['recommendation']}")
            return

        if args.events:
            events = db.list_recent_events(limit=args.limit)
            print(f"=== 最近 {len(events)} 条线索事件 ===")
            for ev in events:
                tag = "LLM" if ev["used_llm"] else "0-Token"
                print(
                    f"  #{ev['id']} [{ev['created_at']}] [{tag}] {ev['event_type']} | {ev['path'] or ev['entity_name'] or '-'}"
                )
                if ev["advice"]:
                    first_line = ev["advice"].splitlines()[0]
                    print(f"      {first_line}")
            return

        stats = db.get_summary_stats()
        print(f"线索库路径: {DB_PATH}")
        print(
            f"账本统计: 实体 {stats['entities']} | 路径 {stats['paths']} | "
            f"待定池 {stats['pending']} | 事件 {stats['events']} | 沉淀规则 {stats['rules']}"
        )
        top_paths = db.list_paths_filtered(label=args.label, drive=args.drive, limit=args.limit)
        if top_paths:
            print(f"\n=== 路径列表（前 {len(top_paths)} 项）===")
            for p in top_paths:
                lbl = LABEL_META.get(p["label"], {}).get("zh", p["label"])
                print(f"  [{lbl:<8}] {format_bytes(p['size_bytes']):>10} | {p['path']} ({p['entity_name']})")
    finally:
        db.close()


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="disk-lineage-agent",
        description="全盘线索链管理与 默认本地 接管 Agent（无参数直接启动图形化 Web 控制台）",
    )
    sub = parser.add_subparsers(dest="command", required=False)

    p_scan = sub.add_parser("scan", help="执行全盘只读扫描、7 类标注与跨盘证据关联")
    p_scan.add_argument(
        "--full",
        action="store_true",
        help="完整扫描（无截断统计 + C:\\Windows + 超大单文件 Top 500 + 空间对账）",
    )
    p_scan.set_defaults(func=cmd_scan)

    p_watch = sub.add_parser(
        "watch", help="启动 默认本地 三合一哨兵（下载建议 + 桌面/文档静默待定 + 注册表安装卸载联动）"
    )
    p_watch.add_argument("--simulate", type=str, default="", help="对指定本地文件模拟一次下载触发")
    p_watch.add_argument("--no-notify", action="store_true", help="模拟测试时不弹出桌面通知")
    p_watch.set_defaults(func=cmd_watch)

    p_web = sub.add_parser(
        "web", help="启动本地交互式 Web 控制台（查看证据链、管理待定池、批量移入回收站与无痛迁移）"
    )
    p_web.add_argument("--host", type=str, default="", help="监听地址（默认 127.0.0.1）")
    p_web.add_argument("--port", type=int, default=0, help="监听端口（默认 8765）")
    p_web.add_argument("--no-browser", action="store_true", help="启动时不自动打开浏览器")
    p_web.set_defaults(func=cmd_web)

    p_query = sub.add_parser("query", help="查询 SQLite 线索库中的标注、跨盘路径与事件链")
    p_query.add_argument("keyword", nargs="?", default="", help="按软件名或路径关键字搜索线索链")
    p_query.add_argument(
        "--label",
        type=str,
        default="all",
        help="按标注过滤（如 pending / rebuildable_cache / orphan_residue）",
    )
    p_query.add_argument("--drive", type=str, default="all", help="按盘符筛选（如 C:）")
    p_query.add_argument("--events", action="store_true", help="查看最近的线索事件日志")
    p_query.add_argument("--limit", type=int, default=15, help="显示条数上限")
    p_query.set_defaults(func=cmd_query)

    return parser


def main() -> None:
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(errors="replace")
    parser = build_parser()
    args = parser.parse_args()
    if not args.command:
        # 双击 exe 或无参数运行时，直接启动本地图形化 Web 控制台
        cfg = load_config()
        web_cfg = cfg.get("web", {})
        run_web_console(
            host=web_cfg.get("host", "127.0.0.1"),
            port=int(web_cfg.get("port", 8765)),
            open_browser=True,
        )
        return
    args.func(args)


if __name__ == "__main__":
    main()
