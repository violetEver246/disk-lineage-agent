from __future__ import annotations

import json
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .config import DB_PATH


def utc_now() -> str:
    return datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds")


class LineageDB:
    """SQLite 线索链数据库：记录实体、7 类标注路径、事件链、沉淀规则与操作审计日志。"""

    def __init__(self, db_path: Path = DB_PATH) -> None:
        self._depth = 0
        self.db_path = db_path
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.conn = sqlite3.connect(str(self.db_path), timeout=15.0, check_same_thread=False)
        self.conn.row_factory = sqlite3.Row
        self.conn.execute("PRAGMA journal_mode = WAL;")
        self.conn.execute("PRAGMA busy_timeout = 15000;")
        self.conn.execute("PRAGMA foreign_keys = ON;")
        self._init_schema()
        self._migrate_schema()

    def _commit(self):
        if not self._depth:
            self.conn.commit()

    @contextmanager
    def atomic(self):
        name = f"batch_{self._depth}"
        self.conn.execute(f"SAVEPOINT {name}")
        self._depth += 1
        try:
            yield
        except BaseException:
            self.conn.execute(f"ROLLBACK TO {name}")
            raise
        finally:
            self._depth -= 1
            self.conn.execute(f"RELEASE {name}")

    def close(self) -> None:
        self.conn.close()

    def _init_schema(self) -> None:
        self.conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS entities (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                canonical_key TEXT UNIQUE NOT NULL,
                name TEXT NOT NULL,
                kind TEXT NOT NULL DEFAULT 'software',
                publisher TEXT DEFAULT '',
                version TEXT DEFAULT '',
                status TEXT NOT NULL DEFAULT 'active',
                install_drive TEXT DEFAULT '',
                notes TEXT DEFAULT '',
                first_seen TEXT NOT NULL,
                last_seen TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS paths (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                entity_id INTEGER NOT NULL,
                path TEXT UNIQUE NOT NULL,
                drive TEXT NOT NULL,
                role TEXT NOT NULL,
                label TEXT NOT NULL DEFAULT 'pending',
                what_is_it TEXT DEFAULT '',
                purpose TEXT DEFAULT '',
                size_bytes INTEGER DEFAULT 0,
                risk_level TEXT NOT NULL DEFAULT 'unknown',
                evidence TEXT DEFAULT '',
                recommendation TEXT DEFAULT '',
                is_reparse_point INTEGER DEFAULT 0,
                user_confirmed INTEGER DEFAULT 0,
                action_status TEXT NOT NULL DEFAULT 'none',
                last_checked TEXT NOT NULL,
                FOREIGN KEY (entity_id) REFERENCES entities(id) ON DELETE CASCADE
            );

            CREATE TABLE IF NOT EXISTS events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                entity_id INTEGER,
                event_type TEXT NOT NULL,
                path TEXT DEFAULT '',
                source_url TEXT DEFAULT '',
                details_json TEXT DEFAULT '{}',
                advice TEXT DEFAULT '',
                used_llm INTEGER DEFAULT 0,
                created_at TEXT NOT NULL,
                FOREIGN KEY (entity_id) REFERENCES entities(id) ON DELETE SET NULL
            );

            CREATE TABLE IF NOT EXISTS learned_rules (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                pattern TEXT UNIQUE NOT NULL,
                software_name TEXT NOT NULL,
                default_cache_hint TEXT DEFAULT '',
                migration_strategy TEXT DEFAULT '',
                risk_level TEXT DEFAULT 'medium',
                source TEXT DEFAULT 'builtin',
                updated_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS action_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                path_id INTEGER,
                action_type TEXT NOT NULL,
                source_path TEXT NOT NULL,
                target_path TEXT DEFAULT '',
                size_bytes INTEGER DEFAULT 0,
                status TEXT NOT NULL,
                message TEXT DEFAULT '',
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS large_files (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                path TEXT UNIQUE NOT NULL,
                drive TEXT NOT NULL,
                size_bytes INTEGER NOT NULL,
                ext TEXT DEFAULT '',
                category TEXT DEFAULT '',
                advice TEXT DEFAULT '',
                last_checked TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS scan_meta (
                key TEXT UNIQUE NOT NULL,
                value_json TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );

            CREATE INDEX IF NOT EXISTS idx_paths_nocase ON paths(path COLLATE NOCASE);
            CREATE INDEX IF NOT EXISTS idx_paths_entity ON paths(entity_id);
            CREATE INDEX IF NOT EXISTS idx_paths_drive ON paths(drive);
            CREATE INDEX IF NOT EXISTS idx_events_type ON events(event_type);
            CREATE INDEX IF NOT EXISTS idx_large_files_size ON large_files(size_bytes DESC);
            """
        )
        self._commit()

    def _migrate_schema(self) -> None:
        """兼容旧版数据库，自动补充新增字段。"""
        cols = {row["name"] for row in self.conn.execute("PRAGMA table_info(paths)").fetchall()}
        migrations = [
            ("label", "ALTER TABLE paths ADD COLUMN label TEXT NOT NULL DEFAULT 'pending'"),
            ("what_is_it", "ALTER TABLE paths ADD COLUMN what_is_it TEXT DEFAULT ''"),
            ("purpose", "ALTER TABLE paths ADD COLUMN purpose TEXT DEFAULT ''"),
            ("delete_impact", "ALTER TABLE paths ADD COLUMN delete_impact TEXT DEFAULT ''"),
            ("sub_actions_json", "ALTER TABLE paths ADD COLUMN sub_actions_json TEXT DEFAULT '[]'"),
            ("user_confirmed", "ALTER TABLE paths ADD COLUMN user_confirmed INTEGER DEFAULT 0"),
            ("action_status", "ALTER TABLE paths ADD COLUMN action_status TEXT NOT NULL DEFAULT 'none'"),
        ]
        for col_name, sql in migrations:
            if col_name not in cols:
                self.conn.execute(sql)
        self.conn.execute("CREATE INDEX IF NOT EXISTS idx_paths_label ON paths(label)")
        self._commit()

    def upsert_entity(
        self,
        canonical_key: str,
        name: str,
        kind: str = "software",
        publisher: str = "",
        version: str = "",
        status: str = "active",
        install_drive: str = "",
        notes: str = "",
    ) -> int:
        now = utc_now()
        row = self.conn.execute(
            "SELECT id FROM entities WHERE canonical_key = ?", (canonical_key,)
        ).fetchone()
        if row:
            self.conn.execute(
                """
                UPDATE entities
                SET name = ?, kind = ?, publisher = COALESCE(NULLIF(?, ''), publisher),
                    version = COALESCE(NULLIF(?, ''), version),
                    status = ?,
                    install_drive = COALESCE(NULLIF(?, ''), install_drive),
                    notes = COALESCE(NULLIF(?, ''), notes),
                    last_seen = ?
                WHERE id = ?
                """,
                (name, kind, publisher, version, status, install_drive, notes, now, row["id"]),
            )
            self._commit()
            return int(row["id"])

        cur = self.conn.execute(
            """
            INSERT INTO entities
                (canonical_key, name, kind, publisher, version, status, install_drive, notes, first_seen, last_seen)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (canonical_key, name, kind, publisher, version, status, install_drive, notes, now, now),
        )
        self._commit()
        return int(cur.lastrowid)

    def upsert_path(
        self,
        entity_id: int,
        path: str,
        role: str,
        size_bytes: int = 0,
        risk_level: str = "unknown",
        evidence: str = "",
        recommendation: str = "",
        is_reparse_point: bool = False,
        label: str = "pending",
        what_is_it: str = "",
        purpose: str = "",
        delete_impact: str = "",
        sub_actions: list[dict[str, Any]] | None = None,
    ) -> int:
        now = utc_now()
        norm_path = str(Path(path))
        drive = Path(norm_path).drive.upper() or "?"
        sub_json = json.dumps(sub_actions or [], ensure_ascii=False)

        existing = self.conn.execute(
            "SELECT id, label, user_confirmed, role, action_status FROM paths WHERE path = ? COLLATE NOCASE",
            (norm_path,),
        ).fetchone()
        if existing:
            # 如果用户已经人工确认过标签（如标为「用户资产」），自动扫描绝不覆盖用户的标注
            if existing["action_status"] == "migrated" or (
                existing["role"] == "migrated_target" and existing["action_status"] == "none"
            ):
                self.conn.execute(
                    "UPDATE paths SET size_bytes=?,last_checked=? WHERE id=?",
                    (int(size_bytes), now, existing["id"]),
                )
                self._commit()
                return int(existing["id"])
            if existing["action_status"] in {"recycled", "missing"} and existing["label"] in {
                "installer",
                "orphan_residue",
                "rebuildable_cache",
            }:
                self.conn.execute("UPDATE paths SET user_confirmed=0 WHERE id=?", (existing["id"],))
                final_label = label
            else:
                final_label = existing["label"] if existing["user_confirmed"] else label
            if final_label != label:
                delete_impact = "人工锁定标注，请按实际内容判断。"
                recommendation = "遵循人工标注，请先核对文件用途。"
            if final_label != "active_app":
                sub_json = "[]"
            self.conn.execute(
                """
                UPDATE paths
                SET entity_id = ?, drive = ?, role = ?, label = ?,
                    what_is_it = COALESCE(NULLIF(?, ''), what_is_it),
                    purpose = COALESCE(NULLIF(?, ''), purpose),
                    delete_impact = COALESCE(NULLIF(?, ''), delete_impact),
                    sub_actions_json = ?,
                    size_bytes = ?, risk_level = ?, evidence = ?, recommendation = ?,
                    is_reparse_point = ?, action_status = 'none', last_checked = ?
                WHERE id = ?
                """,
                (
                    entity_id,
                    drive,
                    role,
                    final_label,
                    what_is_it,
                    purpose,
                    delete_impact,
                    sub_json,
                    int(size_bytes),
                    risk_level,
                    evidence,
                    recommendation,
                    1 if is_reparse_point else 0,
                    now,
                    existing["id"],
                ),
            )
            self._commit()
            return int(existing["id"])

        cur = self.conn.execute(
            """
            INSERT INTO paths
                (entity_id, path, drive, role, label, what_is_it, purpose, delete_impact, sub_actions_json, size_bytes,
                 risk_level, evidence, recommendation, is_reparse_point, user_confirmed, action_status, last_checked)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, 'none', ?)
            """,
            (
                entity_id,
                norm_path,
                drive,
                role,
                label,
                what_is_it,
                purpose,
                delete_impact,
                sub_json,
                int(size_bytes),
                risk_level,
                evidence,
                recommendation,
                1 if is_reparse_point else 0,
                now,
            ),
        )
        self._commit()
        return int(cur.lastrowid)

    def update_path_label(self, path_id: int, label: str, user_confirmed: bool = True) -> bool:
        cur = self.conn.execute(
            "UPDATE paths SET label = ?, user_confirmed = ?, last_checked = ?, delete_impact='', recommendation='已人工确认，请按实际内容判断。', sub_actions_json='[]' WHERE id = ?",
            (label, 1 if user_confirmed else 0, utc_now(), path_id),
        )
        self._commit()
        return cur.rowcount > 0

    def update_path_action_status(self, path_id: int, action_status: str, note: str = "") -> None:
        if note:
            self.conn.execute(
                "UPDATE paths SET action_status = ?, recommendation = ?, last_checked = ? WHERE id = ?",
                (action_status, note, utc_now(), path_id),
            )
        else:
            self.conn.execute(
                "UPDATE paths SET action_status = ?, last_checked = ? WHERE id = ?",
                (action_status, utc_now(), path_id),
            )
        self._commit()

    def get_path_by_id(self, path_id: int) -> dict[str, Any] | None:
        row = self.conn.execute(
            """
            SELECT p.*, e.name AS entity_name, e.status AS entity_status, e.install_drive
            FROM paths p
            JOIN entities e ON p.entity_id = e.id
            WHERE p.id = ?
            """,
            (path_id,),
        ).fetchone()
        return dict(row) if row else None

    def get_paths_by_ids(self, path_ids: list[int]) -> list[dict[str, Any]]:
        if not path_ids:
            return []
        placeholders = ",".join("?" for _ in path_ids)
        rows = self.conn.execute(
            f"""
            SELECT p.*, e.name AS entity_name, e.status AS entity_status, e.install_drive
            FROM paths p
            JOIN entities e ON p.entity_id = e.id
            WHERE p.id IN ({placeholders})
            """,
            path_ids,
        ).fetchall()
        return [dict(r) for r in rows]

    def add_event(
        self,
        event_type: str,
        entity_id: int | None = None,
        path: str = "",
        source_url: str = "",
        details: dict[str, Any] | None = None,
        advice: str = "",
        used_llm: bool = False,
    ) -> int:
        cur = self.conn.execute(
            """
            INSERT INTO events
                (entity_id, event_type, path, source_url, details_json, advice, used_llm, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                entity_id,
                event_type,
                path,
                source_url,
                json.dumps(details or {}, ensure_ascii=False),
                advice,
                1 if used_llm else 0,
                utc_now(),
            ),
        )
        self._commit()
        return int(cur.lastrowid)

    def log_action(
        self,
        path_id: int | None,
        action_type: str,
        source_path: str,
        target_path: str = "",
        size_bytes: int = 0,
        status: str = "ok",
        message: str = "",
    ) -> int:
        cur = self.conn.execute(
            """
            INSERT INTO action_logs
                (path_id, action_type, source_path, target_path, size_bytes, status, message, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (path_id, action_type, source_path, target_path, int(size_bytes), status, message, utc_now()),
        )
        self._commit()
        return int(cur.lastrowid)

    def list_action_logs(self, limit: int = 30) -> list[dict[str, Any]]:
        rows = self.conn.execute("SELECT * FROM action_logs ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
        return [dict(r) for r in rows]

    def upsert_rule(
        self,
        pattern: str,
        software_name: str,
        default_cache_hint: str,
        migration_strategy: str,
        risk_level: str = "medium",
        source: str = "learned",
    ) -> None:
        self.conn.execute(
            """
            INSERT INTO learned_rules
                (pattern, software_name, default_cache_hint, migration_strategy, risk_level, source, updated_at)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(pattern) DO UPDATE SET
                software_name = excluded.software_name,
                default_cache_hint = excluded.default_cache_hint,
                migration_strategy = excluded.migration_strategy,
                risk_level = excluded.risk_level,
                source = excluded.source,
                updated_at = excluded.updated_at
            """,
            (
                pattern.lower(),
                software_name,
                default_cache_hint,
                migration_strategy,
                risk_level,
                source,
                utc_now(),
            ),
        )
        self._commit()

    def find_learned_rule(self, text: str) -> dict[str, Any] | None:
        lowered = text.lower()
        rows = self.conn.execute("SELECT * FROM learned_rules").fetchall()
        for r in rows:
            if r["pattern"] in lowered:
                return dict(r)
        return None

    def get_summary_stats(self) -> dict[str, int]:
        entities = self.conn.execute("SELECT COUNT(*) FROM entities").fetchone()[0]
        paths = self.conn.execute(
            "SELECT COUNT(*) FROM paths WHERE action_status NOT IN ('recycled','missing')"
        ).fetchone()[0]
        events = self.conn.execute("SELECT COUNT(*) FROM events").fetchone()[0]
        rules = self.conn.execute("SELECT COUNT(*) FROM learned_rules").fetchone()[0]
        pending = self.conn.execute(
            "SELECT COUNT(*) FROM paths WHERE label = 'pending' AND action_status NOT IN ('recycled','missing')"
        ).fetchone()[0]
        return {
            "entities": entities,
            "paths": paths,
            "events": events,
            "rules": rules,
            "pending": pending,
        }

    def list_label_counts(self) -> dict[str, dict[str, int]]:
        rows = self.conn.execute(
            """
            SELECT label, COUNT(*) AS cnt, COALESCE(SUM(size_bytes), 0) AS total_bytes
            FROM paths
            WHERE action_status NOT IN ('recycled','missing')
            GROUP BY label
            """
        ).fetchall()
        return {r["label"]: {"count": int(r["cnt"]), "total_bytes": int(r["total_bytes"])} for r in rows}

    def list_paths_filtered(
        self,
        label: str | None = None,
        drive: str | None = None,
        search: str | None = None,
        include_recycled: bool = False,
        limit: int = 200,
    ) -> list[dict[str, Any]]:
        clauses: list[str] = []
        params: list[Any] = []
        if not include_recycled:
            clauses.append("p.action_status NOT IN ('recycled','missing')")
        if label and label != "all":
            clauses.append("p.label = ?")
            params.append(label)
        if drive and drive != "all":
            clauses.append("UPPER(p.drive) = UPPER(?)")
            params.append(drive)
        if search:
            like = f"%{search}%"
            clauses.append("(p.path LIKE ? OR e.name LIKE ? OR p.what_is_it LIKE ? OR p.evidence LIKE ?)")
            params.extend([like, like, like, like])

        where_sql = ("WHERE " + " AND ".join(clauses)) if clauses else ""
        params.append(limit)
        rows = self.conn.execute(
            f"""
            SELECT p.*, e.name AS entity_name, e.status AS entity_status, e.install_drive
            FROM paths p
            JOIN entities e ON p.entity_id = e.id
            {where_sql}
            ORDER BY p.size_bytes DESC, p.id DESC
            LIMIT ?
            """,
            params,
        ).fetchall()
        return [dict(r) for r in rows]

    def list_top_paths(self, drive: str | None = None, limit: int = 20) -> list[dict[str, Any]]:
        return self.list_paths_filtered(drive=drive, limit=limit)

    def list_recent_events(self, limit: int = 30) -> list[dict[str, Any]]:
        rows = self.conn.execute(
            """
            SELECT ev.*, e.name AS entity_name
            FROM events ev
            LEFT JOIN entities e ON ev.entity_id = e.id
            ORDER BY ev.id DESC
            LIMIT ?
            """,
            (limit,),
        ).fetchall()
        return [dict(r) for r in rows]

    def get_latest_watcher_event(self) -> dict[str, Any] | None:
        row = self.conn.execute(
            """
            SELECT ev.*, e.name AS entity_name
            FROM events ev
            LEFT JOIN entities e ON ev.entity_id = e.id
            WHERE ev.event_type IN ('download_detected', 'silent_pending_tagged', 'software_installed', 'software_uninstalled','watch_removed')
            ORDER BY ev.id DESC
            LIMIT 1
            """
        ).fetchone()
        return dict(row) if row else None

    def upsert_large_file(
        self,
        path: str,
        size_bytes: int,
        ext: str = "",
        category: str = "",
        advice: str = "",
    ) -> None:
        norm_path = str(Path(path))
        drive = Path(norm_path).drive.upper() or "?"
        self.conn.execute(
            """
            INSERT OR REPLACE INTO large_files
                (path, drive, size_bytes, ext, category, advice, last_checked)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (norm_path, drive, int(size_bytes), ext, category, advice, utc_now()),
        )
        self._commit()

    def search_lineage(self, keyword: str) -> list[dict[str, Any]]:
        return self.list_paths_filtered(search=keyword, limit=100)

    def mark_entity_uninstalled(self, canonical_key: str) -> list[dict[str, Any]]:
        """当注册表检测到软件卸载时，将其标记为 uninstalled，并把关联路径升级为疑似卸载残留。"""
        row = self.conn.execute(
            "SELECT id, name FROM entities WHERE canonical_key = ?", (canonical_key,)
        ).fetchone()
        if not row:
            return []
        eid = row["id"]
        self.conn.execute(
            "UPDATE entities SET status = 'uninstalled', last_seen = ? WHERE id = ?",
            (utc_now(), eid),
        )
        # 仅将非用户确认保护的关联路径升级为 orphan_residue
        self.conn.execute(
            """
            UPDATE paths
            SET label = 'orphan_residue',
                risk_level = 'orphan_suspect',
                evidence = evidence || '；注册表监听确认对应软件已卸载',
                recommendation = '对应软件已卸载，确认无个人数据后可安全移入回收站清理。',
                last_checked = ?
            WHERE entity_id = ? AND user_confirmed = 0 AND label = 'active_app' AND role != 'migrated_target' AND action_status = 'none'
            """,
            (utc_now(), eid),
        )
        self._commit()
        rows = self.conn.execute(
            "SELECT * FROM paths WHERE entity_id = ? AND action_status='none' AND label='orphan_residue' AND user_confirmed=0",
            (eid,),
        ).fetchall()
        return [dict(r) for r in rows]

    def replace_large_files(self, files: list[dict[str, Any]]) -> None:
        now = utc_now()
        self.conn.execute("DELETE FROM large_files")
        for f in files:
            self.conn.execute(
                """
                INSERT OR REPLACE INTO large_files
                    (path, drive, size_bytes, ext, category, advice, last_checked)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    f["path"],
                    f["drive"],
                    int(f["size_bytes"]),
                    f.get("ext", ""),
                    f.get("category", ""),
                    f.get("advice", ""),
                    now,
                ),
            )
        self._commit()

    def list_large_files(self, drive: str | None = None, limit: int = 50) -> list[dict[str, Any]]:
        if drive and drive != "all":
            rows = self.conn.execute(
                "SELECT * FROM large_files WHERE UPPER(drive) = UPPER(?) ORDER BY size_bytes DESC LIMIT ?",
                (drive, limit),
            ).fetchall()
        else:
            rows = self.conn.execute(
                "SELECT * FROM large_files ORDER BY size_bytes DESC LIMIT ?", (limit,)
            ).fetchall()
        return [dict(r) for r in rows]

    def set_meta(self, key: str, value: Any) -> None:
        self.conn.execute(
            """
            INSERT INTO scan_meta (key, value_json, updated_at)
            VALUES (?, ?, ?)
            ON CONFLICT(key) DO UPDATE SET value_json = excluded.value_json, updated_at = excluded.updated_at
            """,
            (key, json.dumps(value, ensure_ascii=False), utc_now()),
        )
        self._commit()

    def get_meta(self, key: str, default: Any = None) -> Any:
        row = self.conn.execute("SELECT value_json FROM scan_meta WHERE key = ?", (key,)).fetchone()
        if not row:
            return default
        try:
            return json.loads(row["value_json"])
        except json.JSONDecodeError:
            return default

    def increment_parent_size(self, child_path: str, delta_bytes: int) -> int:
        """实时增量同步：当哨兵捕获文件新增/删除时，自动累加或扣减已纳管父目录的体积（0 Token）。"""
        if delta_bytes == 0:
            return 0
        parents = [str(p) for p in Path(child_path).parents]
        if not parents:
            return 0
        marks = ",".join("?" for _ in parents)
        cur = self.conn.execute(
            f"""UPDATE paths SET size_bytes=max(0,size_bytes+?), last_checked=?
            WHERE path COLLATE NOCASE IN ({marks}) AND action_status NOT IN ('recycled','missing') AND is_reparse_point=0""",
            (delta_bytes, utc_now(), *parents),
        )
        self._commit()
        return cur.rowcount

    def mark_removed(self, path: Path, reason: str, note: str):
        prefix = str(path) + chr(92)
        args = (str(path), len(prefix), prefix)
        where = "path=? COLLATE NOCASE OR substr(path,1,?)=? COLLATE NOCASE"
        self.conn.execute(
            f"UPDATE paths SET action_status=?,recommendation=?,last_checked=? WHERE {where}",
            (reason, note, utc_now(), *args),
        )
        self.conn.execute(f"DELETE FROM large_files WHERE {where}", args)
        self.set_meta("duplicate_groups", {})
        self._commit()

    def software_map(self):
        groups = {}
        rows = self.conn.execute("""
            SELECT e.id,e.name,e.version,e.publisher,e.install_drive,p.path,p.drive,p.role,
                   p.size_bytes,p.label,p.is_reparse_point,p.last_checked
              FROM entities e LEFT JOIN paths p ON e.id=p.entity_id AND p.action_status NOT IN ('recycled','missing')
             WHERE e.kind='software' AND e.status NOT IN ('uninstalled','downloaded')
             ORDER BY e.id, length(p.path)
        """)
        roots = set()
        for row in rows:
            app = groups.setdefault(
                row["id"],
                {
                    "name": row["name"],
                    "publisher": row["publisher"],
                    "version": row["version"],
                    "install_drive": row["install_drive"],
                    "size_bytes": 0,
                    "paths": [],
                },
            )
            if not row["path"]:
                continue
            path = Path(row["path"])
            nested = any((row["id"], parent) in roots for parent in (path, *path.parents))
            counted = not nested and not row["is_reparse_point"]
            if counted:
                app["size_bytes"] += row["size_bytes"]
                roots.add((row["id"], path))
            app["paths"].append(
                {
                    "path": str(path),
                    "drive": row["drive"],
                    "size_bytes": row["size_bytes"],
                    "counted": counted,
                    "label": row["label"],
                    "role": row["role"],
                }
            )
        return sorted(groups.values(), key=lambda a: (-a["size_bytes"], a["name"].casefold()))

    def save_snapshot(self, mode, sizes, drives):
        key = f"snapshot_{mode}"
        old = self.get_meta(key, {})
        now = utc_now()
        current = {str(p).lower(): size for p, size in sizes.items()}
        changes = []
        for p, size in sizes.items():
            before = old.get("sizes", {}).get(str(p).lower())
            if before is not None and before != size:
                changes.append({"path": str(p), "delta": size - before, "size": size})
        changes.sort(key=lambda row: abs(row["delta"]), reverse=True)
        usage = {d["drive"]: d["used"] for d in drives}
        result = {
            "mode": mode,
            "at": now,
            "previous": old.get("at"),
            "rows": changes[:12],
            "drives": {k: v - old["usage"][k] for k, v in usage.items() if k in old.get("usage", {})},
            "observed": len(current),
        }
        with self.atomic():
            self.set_meta(key, {"at": now, "sizes": current, "usage": usage})
            self.set_meta("space_changes", result)
            history = self.get_meta("space_history", [])
            self.set_meta("space_history", (history + [{"at": now, "usage": usage}])[-60:])
        return result
