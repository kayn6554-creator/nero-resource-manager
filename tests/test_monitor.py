import os
import sys
import subprocess
import time
import unittest
from unittest import mock

import monitor
import process_tree
from task_classifier import launch, nero_launch, nero_listeners
from task_registry import Activity


class MonitorTests(unittest.TestCase):
    def test_real_cpu_only_process(self):
        with subprocess.Popen([sys.executable, "-c", "while True: pass"]) as worker:
            try:
                with mock.patch.object(monitor, "gpu_inventory", return_value=([], {}, False, False)):
                    sampler = monitor.Sampler()
                    first = next(row for row in sampler.collect()["processes"] if row["pid"] == worker.pid)
                    time.sleep(.2)
                    next_sample = sampler.collect()
                    then = next(row for row in next_sample["processes"] if row["pid"] == worker.pid)
                self.assertEqual(then["ppid"], os.getpid())
                self.assertEqual(then["uid"], os.geteuid())
                self.assertEqual(then["id"], first["id"])
                self.assertIsNone(first["cpu"])
                self.assertGreater(then["cpu"], 0)
                self.assertGreater(then["rss"], 0)
                self.assertIsNone(then["gpu"])
                self.assertGreater(next_sample["ram_total"], 0)
                self.assertIn("用途未知", then["basis"])
            finally:
                worker.terminate()
                worker.wait(timeout=4)
        self.assertIsNone(monitor.process(worker.pid))

    def test_multiple_users_and_gpu_mapping(self):
        rows = {
            21: {"pid": 21, "ppid": 1, "id": "a", "uid": 1001, "ticks": 1, "user": "alice",
                 "started": 1, "system": False, "cpu_ticks": 90, "rss": 500, "comm": "python"},
            22: {"pid": 22, "ppid": 1, "id": "b", "uid": 1002, "ticks": 2, "user": "bob",
                 "started": 2, "system": False, "cpu_ticks": 20, "rss": 300, "comm": "python"},
        }
        with mock.patch.object(monitor, "pids", return_value=list(rows)), \
             mock.patch.object(monitor, "process", side_effect=lambda pid: dict(rows[pid])), \
             mock.patch.object(monitor, "stat_fields", side_effect=lambda path: ["0"] * 19 + [str(rows[int(path.name)]["ticks"])]), \
             mock.patch.object(monitor, "process_sockets", return_value=([], 0, [], {})):
            sample = monitor.Sampler().collect(([], {22: [{"uuid": "GPU1", "used": 423}]}, False, True))
        self.assertEqual({row["user"] for row in sample["processes"]}, {"alice", "bob"})
        self.assertEqual(sample["processes"][0]["gpu"], [])
        self.assertEqual(sample["processes"][1]["gpu"][0]["used"], 423)

    def test_restart_and_rate(self):
        self.assertIsNone(monitor.rate(1, 3, 1.0))
        self.assertIsNone(monitor.rate(1, None, 1.0))
        self.assertEqual(monitor.rate(11, 3, 2.0), 4.0)

    def test_classification_and_redaction(self):
        command, kind, _, source = launch(
            ["python3", "-u", "/home/operator/serve_ee_sb_ik_candidate.py", "--token", "password-value"],
            "/opt/bin/python3", "python3")
        self.assertEqual(kind, "推理")
        self.assertIn("serve_ee_sb_ik_candidate.py", source)
        self.assertNotIn("password-value", command)
        self.assertEqual(launch(["python3", "-m", "torch.distributed.run", "train.py"],
                                "/usr/bin/python3", "python3")[1], "训练")

    def test_nero_model_names_follow_launch_evidence(self):
        executable = "/usr/bin/python3.11"
        runtime = nero_launch(["python", "-u", "scripts/serve_fast.py", "--port=6713",
                               "--model-dir", "/data/models/m5-stepflag", "--checkpoint", "current.ckpt",
                               "--api-key", "redacted-example"], executable)
        m5, = nero_listeners(runtime, [6713])
        self.assertEqual(m5["name"], "M5 Step Flag")
        self.assertTrue(m5["verified"])
        self.assertTrue(m5["single_close"])
        self.assertNotIn("redacted-example", str(m5))
        mismatch, = nero_listeners(runtime, [6718])
        self.assertEqual(mismatch["name"], "Piper EE-SB 18000 IK 候选")
        self.assertFalse(mismatch["verified"])
        self.assertFalse(mismatch["single_close"])

        for script, port in (("serve_ee_sb.py", 6716), ("serve_ee_sb_ik_candidate.py", 6718),
                             ("serve_ee_sb_fast.py", 6719)):
            with self.subTest(script=script):
                runtime = nero_launch(["python", script, "--port", str(port),
                                       "--checkpoint", "epoch2-step18000.ckpt"], executable)
                listener, = nero_listeners(runtime, [port])
                self.assertTrue(listener["verified"])
                self.assertIn("Piper EE-SB", listener["name"])
        self.assertIsNone(nero_launch(["python", "-c", "serve_fast.py"], executable))

    def test_task_tree_has_no_double_count(self):
        base = {"uid": 1000, "user": "agent", "system": False, "cgroup": "/job", "sid": 9, "pgid": 8,
                "started": 10, "comm": "python", "rss": 10, "cpu": 20.0, "gpu": [], "ports": [],
                "client_ids": ["same-inode"], "kind": "训练", "ticks": 20}
        rows = [dict(base, id=str(pid), pid=pid, ppid=parent) for pid, parent in [(8, 1), (12, 8), (14, 12)]]
        tasks = process_tree.group_tasks(rows)
        self.assertEqual(len(tasks), 1)
        self.assertEqual(tasks[0]["pids"], [8, 12, 14])
        self.assertEqual(tasks[0]["rss"], 30)
        self.assertEqual(tasks[0]["clients"], 1)

    def test_idle_is_advisory_and_not_for_inference(self):
        activity = Activity()
        row = {"id": "a", "cpu": 1, "disk_rate": 12, "write_rate": 4, "clients": 0, "tcp": 0,
               "gpu": [{"uuid": "GPU1", "used": 3000}], "started": 0, "kind": "训练"}
        state = {"gpus": [{"uuid": "GPU1", "load": 1}], "gpu_ok": True}
        for instant in range(1000, 1620, 10):
            result = activity.update([row], {**state, "timestamp": instant}, instant)
        self.assertEqual(result["a"][0], "疑似闲置")
        row["kind"] = "推理"
        self.assertEqual(activity.update([row], {**state, "timestamp": 1620}, 1620)["a"][0], "低活动")
