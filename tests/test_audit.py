import os
import sqlite3
import tempfile
import unittest
from pathlib import Path

import app
import audit
import monitor
import task_registry
from privileged_client import Problem


class AuditTests(unittest.TestCase):
    def setUp(self):
        sandbox = tempfile.TemporaryDirectory()
        self.addCleanup(sandbox.cleanup)
        self.directory = Path(sandbox.name)
        self.db = self.directory / "console.sqlite3"
        with sqlite3.connect(self.db) as db:
            db.executescript("""
                CREATE TABLE jobs (id TEXT PRIMARY KEY,port INTEGER,name TEXT,owner TEXT,deadline REAL);
                CREATE TABLE history (id INTEGER PRIMARY KEY,at REAL,actor TEXT,action TEXT,target TEXT,detail TEXT);
                INSERT INTO jobs VALUES ('boot.10.50', 6716, 'M5', 'original-registrar', NULL);
                INSERT INTO history VALUES (6,10,'alice','请求停止','M5','before');
            """)
        audit.migrate(self.db)

    def test_additive_migration(self):
        audit.migrate(self.db)
        total, entries = audit.query(self.db, {})
        self.assertEqual(total, 1)
        self.assertEqual(entries[0]["id"], "legacy:6")
        records, old = task_registry.load(self.db)
        live = {"id": "boot.10.50.1002", "ports": [6716]}
        self.assertEqual(task_registry.record_for(live, records, old)["registered_by"], "original-registrar")
        with audit.transaction(self.db) as db:
            self.assertEqual(db.execute("SELECT count(*) FROM history").fetchone()[0], 1)
            self.assertEqual(db.execute("PRAGMA journal_mode").fetchone()[0], "wal")

    def test_registration_identities_and_filters(self):
        task = {"id": "boot.10.50.1002", "pid": 10, "user": "linux-owner"}
        record = task_registry.register(self.db, "113", task, "operator",
                                        {"name": "actual task", "owner": "researcher", "minutes": 30})
        self.assertEqual(record["owner"], "researcher")
        events = audit.query(self.db, {"actor": "operator", "owner": "linux-owner", "task": "actual"})[1]
        self.assertEqual(len(events), 1)
        records, _ = task_registry.load(self.db)
        self.assertEqual(records[task["id"]]["registered_by"], "operator")

    def test_pagination_and_export(self):
        with audit.transaction(self.db) as db:
            for index in range(62):
                audit.add_event(db, audit.event("113", "operator", "alice", "task",
                                                "SIGTERM", result="=1+1", at=index + 50))
        total, page = audit.query(self.db, {"action": "SIGTERM", "from": 50, "to": 112}, 30, 30, include_data=True)
        self.assertEqual(total, 62)
        self.assertEqual(len(page), 30)
        export = audit.export_csv(page).decode("utf-8-sig")
        self.assertIn("'=1+1", export)
        self.assertEqual(len(export.splitlines()), 31)

    def test_manual_ai_origin_is_audited_and_attributed(self):
        task = {"id": "boot.22.60.1002", "pid": 22, "user": "linux-owner"}
        first = task_registry.register(self.db, "113", task, "alice", {"name": "task", "ai_agent": "codex"})
        task["record"] = {**first, "registered_by": "alice"}
        later = task_registry.register(self.db, "113", task, "bob", {"name": "new name"})
        self.assertEqual(task_registry.manual_origin(later)["label"], "登记人 alice")
        self.assertEqual(task_registry.manual_origin(later)["source"], "manual")
        _, events = audit.query(self.db, {"actor": "alice"}, include_data=True)
        self.assertEqual(events[0]["data"]["after"]["ai_agent"], "codex")
        with self.assertRaises(Problem):
            task_registry.register(self.db, "113", task, "bob", {"name": "name", "ai_agent": "unknown-tool"})
        removed = task_registry.register(self.db, "113", task, "bob", {"name": "new name", "ai_agent": ""})
        self.assertIsNone(task_registry.manual_origin(removed))

    def test_interrupted_request_stays_auditable(self):
        with audit.transaction(self.db) as db:
            audit.add_event(db, audit.event("113", "alice", "bob", "queued", "关闭请求",
                                            request_id="xyz", before={"sample": 6}))
        audit.reconcile_interruptions(self.db)
        audit.reconcile_interruptions(self.db)
        total, rows = audit.query(self.db, {"action": "关闭失败"}, include_data=True)
        self.assertEqual(total, 1)
        self.assertEqual(rows[0]["data"]["before"], {"sample": 6})
        self.assertIn("结果未知", rows[0]["data"]["result"])

    def test_single_use_web_tickets_and_unenrolled_user(self):
        console = app.Console(self.directory, "113")
        with self.assertRaises(Problem):
            console.issue_ticket(60000, None)
        ticket = console.issue_ticket(os.geteuid(), None)
        token, session = console.login(ticket)
        self.assertEqual(session[0], monitor.username(os.geteuid()))
        self.assertIsNone(session[2])
        self.assertEqual(console.session(token), session)
        with self.assertRaises(Problem):
            console.login(ticket)
        with self.assertRaises(Problem):
            console.privileged("plan", session, {})
