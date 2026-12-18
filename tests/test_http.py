import json
import os
import tempfile
import threading
import unittest
from http.server import ThreadingHTTPServer
from pathlib import Path
from urllib import error, request

import app
import audit


class HTTPTests(unittest.TestCase):
    def test_login_limits_read_and_write_and_audit_export(self):
        with tempfile.TemporaryDirectory() as folder:
            console = app.Console(Path(folder), "113")
            with ThreadingHTTPServer(("127.0.0.1", 0), app.Handler) as server:
                server.console = console
                thread = threading.Thread(target=server.serve_forever, daemon=True)
                thread.start()
                try:
                    base = f"http://127.0.0.1:{server.server_port}"
                    def press(route, data=None, token=None, origin=None):
                        headers = {}
                        if data is not None:
                            headers = {"Content-Type": "application/json", "Origin": origin or base}
                        if token:
                            headers["Authorization"] = f"Bearer {token}"
                        req = request.Request(base + route, headers=headers,
                                              data=json.dumps(data).encode() if data is not None else None)
                        with request.urlopen(req, timeout=4) as response:
                            return response.read()
                    with self.assertRaises(error.HTTPError) as failed:
                        press("/api/state")
                    self.assertEqual(failed.exception.code, 401)
                    ticket = console.issue_ticket(os.geteuid(), None)
                    with self.assertRaises(error.HTTPError) as failed:
                        press("/api/login", {"ticket": ticket}, origin="http://127.0.0.1:1234")
                    self.assertEqual(failed.exception.code, 403)
                    token = json.loads(press("/api/login", {"ticket": ticket}))["token"]
                    self.assertTrue(json.loads(press("/api/state", token=token))["waiting"])
                    with self.assertRaises(error.HTTPError) as failed:
                        press("/api/execute", {"plan": "any"}, token=token)
                    self.assertEqual(failed.exception.code, 403)
                    with audit.transaction(console.db) as db:
                        for number in range(149):
                            audit.add_event(db, audit.event("113", "alice", "bob", "fixture", "SIGTERM",
                                                            at=number, result="done"))
                    page = json.loads(press("/api/audit?actor=alice&page=2", token=token))
                    self.assertEqual(page["total"], 149)
                    self.assertEqual(len(page["entries"]), 30)
                    exported = press("/api/export?owner=bob", token=token).decode("utf-8-sig")
                    self.assertEqual(len(exported.splitlines()), 150)
                    self.assertEqual(exported.count("\ufeff"), 0)
                finally:
                    server.shutdown()
                    thread.join(timeout=3)
