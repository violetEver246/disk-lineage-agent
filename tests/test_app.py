import json
import os
import re
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import patch
from urllib.error import HTTPError
from urllib.request import Request, urlopen

from src import advisor, dedup, executor, scanner, watcher, web
from src.classify import classify_file, source_site
from src.db import LineageDB


class Local(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        # Windows runners may use an 8.3 alias (RUNNER~1) for TEMP. Use the
        # canonical path for fixtures, as production rejects path aliases.
        self.root = Path(temp.name).resolve(strict=True)
        self.db = LineageDB(self.root / "db.sqlite")
        self.addCleanup(self.db.close)
        self.eid = self.db.upsert_entity("sample", "sample")
        self.enterContext(patch.object(executor, "collect_running_process_paths", return_value=[]))
        self.recycle = self.enterContext(
            patch.object(executor, "send_to_recycle_bin", return_value=(False, "mock"))
        )
        self.enterContext(patch.object(advisor, "_best_target_drive", return_value="D:"))

    def add(self, path, label="active_app", size=0):
        return self.db.upsert_path(self.eid, str(path), "test", label=label, size_bytes=size)

    def test_artifacts(self):
        d = self.root / "Downloads"
        d.mkdir()
        for ext in ["mp4", "gguf", "zip", "exe", "zzz", "msi"]:
            p = d / ("a." + ext)
            with p.open("wb") as file:
                file.truncate(51 * 1024 * 1024)
            watcher.process_detected_file(self.db, {}, p, notify=False)
        scanner._scan_downloads_and_desktop(self.db, self.root)
        rows = self.db.list_paths_filtered()
        self.assertEqual(len(rows), 6)
        for row in rows:
            self.assertEqual(row["label"], classify_file(Path(row["path"]))[1])
            self.assertEqual(executor.check_cleanup_eligibility(row)[0], row["path"].endswith(".msi"))

    def test_old_unsafe_label(self):
        p = self.root / "sample.mp4"
        p.touch()
        pid = self.add(p, "installer")
        self.assertEqual(executor.batch_recycle(self.db, [pid])["blocked_or_failed"], 1)

    def test_years(self):
        for name in ("2024", "2025"):
            (self.root / name).mkdir()
        result = scanner.analyze_dir_insights(self.root, scanner.probe_dir_fingerprint(self.root), {})
        self.assertFalse(result["redundant_versions"])
        self.assertFalse(result["sub_actions"])

    def test_versions(self):
        p = self.root / "nvm"
        for name in ["v9", "v10"]:
            (p / name).mkdir(parents=True)
        result = scanner.analyze_dir_insights(p, scanner.probe_dir_fingerprint(p), {})
        self.assertEqual(result["active_versions"], ["v10"])
        self.assertFalse(result["sub_actions"])

    def test_ancestors(self):
        p = self.root / "photo"
        cache = p / "Cache"
        cache.mkdir(parents=True)
        pid = self.add(p)
        self.assertTrue(executor.recycle_subpath(self.db, str(cache))["ok"])
        self.db.update_path_label(pid, "user_asset")
        self.add(p)
        self.assertFalse(executor.recycle_subpath(self.db, str(cache))["ok"])
        self.assertFalse(executor.recycle_subpath(self.db, str(self.root))["ok"])
        self.recycle.assert_not_called()

    def test_protected_descendant(self):
        p = self.root / "Cache"
        p.mkdir()
        pid = self.add(p, "rebuildable_cache")
        self.add(p / "doc", "user_asset")
        self.assertFalse(executor.batch_recycle(self.db, [pid])["eligible_or_done"])

    def test_nested_migrate(self):
        folder = self.root / "sample"
        folder.mkdir()
        result = executor.migrate_with_junction(self.db, self.add(folder), str(folder / "child"))
        self.assertFalse(result["ok"])
        self.assertIn("嵌套", result["message"])

    def test_file_migrate_failure(self):
        p = self.root / "a.txt"
        p.write_text("test")
        pid = self.add(p)
        out = self.root / "target"
        result = executor.migrate_with_junction(self.db, pid, str(out), False)
        self.assertFalse(result["ok"])
        self.recycle.assert_called_once()
        self.assertEqual(p.read_bytes(), (out / p.name).read_bytes())
        self.assertEqual(self.db.get_path_by_id(pid)["action_status"], "none")

    def test_dir_migrate_partial(self):
        p = self.root / "folder"
        p.mkdir()
        (p / "file").write_text("sample")
        pid = self.add(p)
        out = self.root / "other"
        result = executor.migrate_with_junction(self.db, pid, str(out), False)
        self.assertTrue(result.get("partial"), result)
        self.assertTrue(p.is_junction())
        self.assertTrue(p.samefile(out / p.name))
        self.assertEqual((p / "file").read_text(), "sample")
        self.assertTrue((self.root / "folder.__migrate_bak__").is_dir())
        p.rmdir()

    def test_junction_failure(self):
        p = self.root / "folder"
        p.mkdir()
        with patch.object(executor._winapi, "CreateJunction", side_effect=OSError("mock")):
            result = executor.migrate_with_junction(self.db, self.add(p), str(self.root / "new"), False)
        self.assertFalse(result["ok"])
        self.assertIn("恢复", result["message"])
        self.assertTrue(p.is_dir())
        self.recycle.assert_not_called()

    def test_duplicate_changes(self):
        d = self.root / "Downloads"
        d.mkdir()
        a, b = d / "a.bin", d / "b.bin"
        for p in (a, b):
            p.write_bytes(b"a" * 1048576)
        with (
            patch.dict(os.environ, USERPROFILE=str(self.root)),
            patch.object(dedup, "get_fixed_drives", return_value=[]),
        ):
            r = dedup.scan_duplicate_large_files(self.db, 1)
        self.assertEqual(r["group_count"], 1)
        self.assertTrue(executor.recycle_subpath(self.db, str(b), duplicate=True)["ok"])
        a.write_bytes(b"b" * 1048576)
        self.assertFalse(executor.recycle_subpath(self.db, str(b), duplicate=True)["ok"])
        self.assertFalse(executor.recycle_subpath(self.db, str(b))["ok"])

    def test_privacy(self):
        cfg = {"llm": {"enabled": True, "api_key": "fake", "api_key_env": "FAKE_TEST_ONLY"}}
        url = "https://name:pass@example.org/private/file?k=1#data"
        self.assertEqual(source_site(url), "https://example.org")
        with patch.object(advisor, "_call_openai_compat", return_value=None) as model:
            advisor.advise_for_download(self.db, cfg, "z1234.zip", "z1234.zip", 9, url)
            model.assert_not_called()
            cfg["llm"]["auto_download"] = True
            advisor.advise_for_download(self.db, cfg, "z1234.zip", "z1234.zip", 9, url)
            self.assertEqual(model.call_args.kwargs["source_url"], "https://example.org")

    def test_atomicity(self):
        with self.assertRaises(ValueError):
            with self.db.atomic():
                self.add(self.root / "A")
                raise ValueError
        self.assertEqual(self.db.get_summary_stats()["paths"], 0)

    def test_growth(self):
        p = self.root / "A"
        d = [{"drive": "C:", "used": 10}]
        self.assertFalse(self.db.save_snapshot("quick", {p: 5}, d)["previous"])
        self.assertFalse(self.db.save_snapshot("full", {p: 15}, d)["previous"])
        d[0]["used"] = 14
        result = self.db.save_snapshot("quick", {p: 9}, d)
        self.assertEqual(result["rows"][0]["delta"], 4)
        self.assertEqual(result["drives"]["C:"], 4)

    def test_watch_delta(self):
        d = self.root / "work"
        d.mkdir()
        pid = self.add(d, size=10)
        a = d / "notes"
        for count in (2, 3, 3):
            a.write_bytes(b"1" * count)
            watcher.record_silent_pending_item(self.db, a)
            self.assertEqual(self.db.get_path_by_id(pid)["size_bytes"], 10 + count)
        a.rename(d / "renamed")
        watcher._removed(self.db, a)
        self.assertEqual(self.db.get_path_by_id(pid)["size_bytes"], 10)

    def test_size(self):
        d = self.root / "work"
        d.mkdir()
        (d / "file").write_bytes(b"abc")
        self.assertEqual(scanner.calc_dir_size_readonly(d), (3, False))
        self.assertTrue(scanner.calc_dir_size_readonly(d, max_seconds=0)[1])

    def test_session(self):
        with (
            patch.object(web, "LineageDB", return_value=self.db),
            patch.object(web, "load_config", return_value={}),
        ):
            server = web.create_server(port=0)
            self.addCleanup(server.server_close)
            threading.Thread(target=server.serve_forever, daemon=True).start()
            self.addCleanup(server.shutdown)
            url = f"http://127.0.0.1:{server.server_port}"
            html = urlopen(url).read().decode()
            token = re.search(r'"X-DLA-Session":"([^"]+)"', html)[1]
            self.assertNotIn("__DLA_SESSION__", html)

            def post(data, session=token):
                req = Request(
                    url + "/api/cleanup", data=json.dumps(data).encode(), headers={"X-DLA-Session": session}
                )
                return json.loads(urlopen(req).read())

            with self.assertRaises(HTTPError) as exc:
                post({}, "invalid")
            self.assertEqual(exc.exception.code, 403)
            p = self.root / "sample.msi"
            p.touch()
            data = {"path_ids": [self.add(p, "installer")]}
            preview = post(data)
            self.assertIn("plan", preview)
            p.write_bytes(b"changed")
            with self.assertRaises(HTTPError):
                post(dict(data, plan=preview["plan"], dry_run=False))
            self.recycle.assert_not_called()
            with patch.object(web, "get_fixed_drives", return_value=[]):
                self.assertIn("history", json.loads(urlopen(url + "/api/overview").read()))

    def test_scans(self):
        home = self.root / "user"
        data = self.root / "data"
        folders = [
            home / "Downloads",
            home / "Desktop",
            home / "Documents",
            data / "Photos" / "2024",
            data / "Photos" / "2025",
        ]
        for p in folders:
            p.mkdir(parents=True)
        p = home / "Documents" / "photo.jpg"
        p.write_bytes(b"abc")
        (data / "foo.gGuf").write_bytes(b"x")
        drives = [
            dict(drive=drive, total=200, used=50, free=150, used_pct=25, root=str(path))
            for drive, path in [("C:", home), ("D:", data)]
        ]
        real_scan = os.scandir

        def isolated(path):
            if not Path(path).is_relative_to(self.root):
                raise PermissionError()
            return real_scan(path)

        self.enterContext(
            patch.dict(
                os.environ, USERPROFILE=str(home), PROGRAMDATA=str(home / "pd"), WINDIR=str(home / "Win")
            )
        )
        self.enterContext(patch.object(scanner, "REPORTS_DIR", self.root))
        self.enterContext(patch.object(os, "scandir", isolated))
        for name, value in [
            ("get_fixed_drives", drives),
            ("collect_env_path_refs", {}),
            ("collect_running_process_paths", []),
            ("collect_start_menu_tokens", {}),
            ("collect_installed_apps", []),
        ]:
            self.enterContext(patch.object(scanner, name, return_value=value))
        for mode in ["quick", "full", "quick"]:
            result = scanner.run_full_scan(self.db, {"scan": {"min_dir_size_mb": 0}}, mode)
            self.assertEqual(result["mode"], mode)
            self.assertTrue(Path(result["report_path"]).exists())
            p.write_bytes(p.read_bytes() + b"x")
        self.assertEqual(self.db.get_meta("space_changes")["rows"][0]["delta"], 2)
        rows = self.db.list_paths_filtered()
        self.assertEqual(next(r["label"] for r in rows if r["path"].endswith("gGuf")), "pending")
        self.assertEqual(next(r["label"] for r in rows if r["path"].endswith("Photos")), "user_asset")

    def test_software_map(self):
        self.add(Path(r"C:\App"), size=100)
        self.add(Path(r"C:\App\inc"), size=50)
        self.add(Path(r"D:\App"), size=30)
        apps = self.db.software_map()
        self.assertEqual(apps[0]["size_bytes"], 130)
        self.assertEqual(len(apps[0]["paths"]), 3)

    def test_approved_subset(self):
        p = self.root / "x.msi"
        p.touch()
        pid = self.add(p, "installer")
        result = executor.batch_recycle(self.db, [pid], dry_run=False, approved=set())
        self.assertEqual(result["blocked_or_failed"], 1)
        self.recycle.assert_not_called()

    def test_new_file_same_name(self):
        p = self.root / "x.bin"
        pid = self.add(p, "pending")
        self.db.update_path_label(pid, "installer")
        self.db.mark_removed(p, "missing", "test")
        self.add(p, "pending")
        self.assertEqual(self.db.get_path_by_id(pid)["label"], "pending")

    def test_guard_process(self):
        p = self.root / "x.msi"
        p.touch()
        pid = self.add(p, "installer")
        with patch.object(executor, "collect_running_process_paths", return_value=[("test", str(p))]):
            self.assertFalse(executor.batch_recycle(self.db, [pid])["eligible_or_done"])

    def test_duplicate_cancellation(self):
        (self.root / "Downloads").mkdir()
        self.db.set_meta("duplicate_groups", {"old": True})

        def stop(*args):
            raise InterruptedError()

        with (
            patch.dict(os.environ, USERPROFILE=str(self.root)),
            patch.object(dedup, "get_fixed_drives", return_value=[]),
        ):
            with self.assertRaises(InterruptedError):
                dedup.scan_duplicate_large_files(self.db, 1, progress=stop)
        self.assertTrue(self.db.get_meta("duplicate_groups")["old"])

    def test_recycle_success_and_audit(self):
        p = self.root / "sample.msi"
        p.write_text("test")
        pid = self.add(p, "installer", 4)
        self.db.upsert_large_file(str(p), 4)

        def stub(path):
            Path(path).rename(self.root / "simulated.bin")
            return True, "sample"

        self.recycle.side_effect = stub
        res = executor.batch_recycle(self.db, [pid], False)
        self.assertEqual(res["eligible_or_done"], 1)
        self.assertEqual(self.db.get_path_by_id(pid)["action_status"], "recycled")
        self.assertFalse(self.db.list_large_files())
        self.assertEqual(self.db.list_action_logs()[0]["status"], "ok")

    def test_file_migration_commit(self):
        p = self.root / "source.bin"
        p.write_text("test")
        pid = self.add(p, "pending", 4)

        def stub(path):
            Path(path).rename(self.root / "recycled.bin")
            return True, "sample"

        self.recycle.side_effect = stub
        res = executor.migrate_with_junction(self.db, pid, str(self.root / "folder"), False)
        self.assertTrue(res["ok"], res)
        row = self.db.get_path_by_id(pid)
        self.assertEqual(row["action_status"], "migrated")
        self.assertEqual(Path(row["path"]).read_text(), "test")
