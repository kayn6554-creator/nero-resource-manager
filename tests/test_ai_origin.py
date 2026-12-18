import os
import signal
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

import ai_origin
import monitor
from task_classifier import ai_entry


def row(pid, ppid, *, sid=1, start=1, uid=1000, agent=None):
    return {"pid": pid, "ppid": ppid, "id": f"{monitor.BOOT_ID}.{pid}.{start}.{uid}",
            "uid": uid, "ticks": start, "sid": sid, "system": False, "ai_tool": agent}


class OriginTests(unittest.TestCase):
    def test_recognize_entrypoint_not_command_text(self):
        self.assertEqual(ai_entry(["codex", "exec"], "/bin/codex"), "codex")
        self.assertEqual(ai_entry(["node", "/usr/lib/node_modules/@openai/codex/bin/codex.js"],
                                  "/usr/bin/node"), "codex")
        self.assertEqual(ai_entry(["python", "-m", "aider"], "/usr/bin/python3.11"), "aider")
        self.assertIsNone(ai_entry(["bash", "-c", "codex"], "/usr/bin/bash"))
        self.assertIsNone(ai_entry(["node", "-e", "say('codex')"], "/usr/bin/node"))
        self.assertIsNone(ai_entry(["node", "/other.js", "/@openai/codex/bin/codex.js"], "/usr/bin/node"))

    def test_inherit_then_remember_and_never_reuse_a_pid(self):
        runner = row(20, 10, start=4, agent="codex")
        child = row(30, 20, start=7)
        other_user = row(40, 20, start=8, uid=1001)
        items = ai_origin.annotate([child, other_user, runner], [], {})
        self.assertEqual(items[0]["ai_origin"]["source"], "ancestry")
        self.assertIsNone(items[1]["ai_origin"])
        self.assertEqual(items[2]["ai_origin"]["source"], "agent")
        remembered = {item["id"]: item["ai_origin"] for item in items if item["ai_origin"]}
        orphan = {**child, "ppid": 1}
        self.assertEqual(ai_origin.annotate([orphan], [], remembered)[0]["ai_origin"]["source"], "observed")
        restarted = row(30, 1, start=12)
        self.assertIsNone(ai_origin.annotate([restarted], [], remembered)[0]["ai_origin"])

    def test_marker_rejects_reused_leader_and_cross_uid(self):
        a = row(41, 1, sid=40, start=21)
        b = row(42, 1, sid=40, start=22, uid=1001)
        mark = {"id": row(40, 1, start=20)["id"], "pid": 40, "start": 20, "uid": 1000,
                "agent": "codex", "label": "test"}
        self.assertEqual(ai_origin.annotate([a, b], [mark], {})[0]["ai_origin"]["source"], "registered")
        self.assertIsNone(ai_origin.annotate([a, b], [mark], {})[1]["ai_origin"])
        recycled = row(40, 1, sid=40, start=50)
        self.assertIsNone(ai_origin.annotate([a, recycled], [mark], {})[0]["ai_origin"])

    @unittest.skipIf(os.geteuid() == 0 or not hasattr(os, "pidfd_open"), "requires ordinary Linux UID and pidfd")
    def test_real_launcher_retains_registration_after_leader_exits(self):
        script = Path(__file__).resolve().parents[1] / "scripts" / "ai-run.py"
        with tempfile.TemporaryDirectory() as folder:
            state = Path(folder) / "state"
            program = """import subprocess, sys
job = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(35)'])
print(job.pid, flush=True)
"""
            command = [sys.executable, str(script), "--state", str(state), "--agent", "codex",
                       "--label", "fixture", "--", sys.executable, "-c", program]
            with subprocess.Popen(command, stdout=subprocess.PIPE, text=True) as runner:
                banner = runner.stdout.readline()
                child_pid = int(runner.stdout.readline())
                fd = os.pidfd_open(child_pid)
                try:
                    self.assertIn("已登记 Codex", banner)
                    self.assertEqual(runner.wait(timeout=6), 0)
                    child = monitor.process(child_pid, detail=False)
                    records = ai_origin.recent_markers(state, monitor.BOOT_ID, [child])
                    self.assertEqual(len(records), 1)
                    self.assertEqual(records[0]["pid"], child["sid"])
                    self.assertIsNone(monitor.process(records[0]["pid"], detail=False))
                    tagged = ai_origin.annotate([child], records, {})[0]["ai_origin"]
                    self.assertEqual(tagged["source"], "registered")
                    self.assertEqual(tagged["label"], "fixture")
                    self.assertTrue(tagged["detached"])
                finally:
                    signal.pidfd_send_signal(fd, signal.SIGTERM)
                    os.close(fd)
