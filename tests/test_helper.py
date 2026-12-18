import os
import signal
import socket
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

import audit
import app
import monitor
from helper import resource_helper as helper
from privileged_client import Problem


def process_row(pid, ppid, group=20, uid=1001, name="python", ticks=None):
    return {
        "id": f"{monitor.BOOT_ID}.{pid}.{ticks or pid}.{uid}", "pid": pid, "ppid": ppid,
        "ticks": ticks or pid, "uid": uid, "euid": uid, "privileged": False, "access": "ok", "state": "S",
        "pgid": group, "sid": 20, "cg_raw": "0::/test\n", "unit_path": "/test",
        "exe_name": name, "exe_fingerprint": (1, 2, 3), "comm": name, "user": f"uid{uid}",
    }


class BoundaryTests(unittest.TestCase):
    def test_pid_reuse_and_protected(self):
        old = process_row(20, 1)
        current = process_row(20, 1, ticks=90)
        with self.assertRaises(Problem):
            helper.plan_members(old["id"], {20: current}, set())
        with self.assertRaises(Problem):
            helper.plan_members(current["id"], {20: current}, {20})
        ssh = process_row(20, 1, name="sshd-session")
        with self.assertRaises(Problem):
            helper.plan_members(ssh["id"], {20: ssh}, set())

    def test_cross_uid_and_group_escape_refused(self):
        root = process_row(20, 1)
        rows = {20: root, 25: process_row(25, 20, uid=1004)}
        with self.assertRaises(Problem):
            helper.plan_members(root["id"], rows, set())
        rows[25] = process_row(25, 20, group=25)
        with self.assertRaises(Problem):
            helper.plan_members(root["id"], rows, set())
        rows[25] = process_row(25, 1)
        with self.assertRaises(Problem):
            helper.plan_members(root["id"], rows, set())

    def test_verified_domain_and_cgroup(self):
        root = process_row(20, 1)
        child = process_row(25, 20)
        _, members, domain = helper.plan_members(root["id"], {20: root, 25: child}, set())
        self.assertEqual(domain["type"], "pgrp")
        self.assertEqual(len(members), 2)
        for row in (root, child):
            row["unit_path"] = "/user.slice/user-1001.slice/user@1001.service/app.slice/nero-task-training.service"
            row["cg_raw"] = "0::" + row["unit_path"]
        root["pgid"] = child["pgid"] = 19
        self.assertEqual(helper.plan_members(root["id"], {20: root, 25: child}, set())[2]["type"], "cgroup")

    def test_pids_only_not_fallback(self):
        with mock.patch.object(helper.os, "pidfd_open", side_effect=OSError):
            self.assertFalse(helper.pidfd_ready())


@unittest.skipUnless(monitor.ordinary(os.geteuid()), "Run local process tests as an ordinary Linux user")
class HelperTests(unittest.TestCase):
    def setUp(self):
        sandbox = tempfile.TemporaryDirectory()
        self.addCleanup(sandbox.cleanup)
        path = Path(sandbox.name)
        self.broker = helper.Broker(SimpleNamespace(web_uid=os.geteuid(), members=path / "members",
                                                    state=path, node="113"))
        # Make GPU probe results deterministic; PID and signal handling below are real.
        fake_gpu = mock.patch.object(monitor, "gpu_inventory", return_value=([], {}, False, False))
        fake_gpu.start()
        self.addCleanup(fake_gpu.stop)

    def test_peer_authorization(self):
        uid = os.geteuid()
        with self.assertRaises(Problem):
            self.broker.auth(uid + 1, {"op": "issue"})
        with self.assertRaises(Problem):
            self.broker.control(os.getpid(), uid + 1, {"op": "snapshot"})
        grant = self.broker.auth(uid, {"op": "issue"})["grant"]
        with self.assertRaises(Problem):
            self.broker.identity({"grant": grant})
        with self.assertRaises(Problem):
            self.broker.identity({"grant": grant, "uid": uid + 1}, claim=True)
        self.broker.identity({"grant": grant, "uid": uid}, claim=True)
        self.assertEqual(self.broker.identity({"grant": grant, "actor": "forged"}), uid)
        with self.assertRaises(Problem):
            self.broker.identity({"grant": grant, "uid": uid}, claim=True)

    def test_local_control_limits_actor_and_target_uid(self):
        with tempfile.TemporaryDirectory() as path:
            console = app.Console(Path(path), "113", local_control=True)
            owner = os.geteuid()
            same = process_row(20, 1, uid=owner)
            other = process_row(21, 1, group=21, uid=owner + 1)
            with mock.patch.object(console, "allowed", return_value=True):
                _, foreign = console.login(console.issue_ticket(owner + 1, "forged-claim"))
                _, own = console.login(console.issue_ticket(owner, None))
                with self.assertRaisesRegex(Problem, "后台账号本人"):
                    console.privileged("plan", foreign, {"id": same["id"]})
                with mock.patch.object(helper, "live_rows", return_value={21: other}):
                    with self.assertRaisesRegex(Problem, "自己名下"):
                        console.privileged("plan", own, {"id": other["id"]})

    def test_local_control_performs_verified_stop_and_syncs_audit(self):
        with tempfile.TemporaryDirectory() as path:
            console = app.Console(Path(path), "113", local_control=True)
            _, own = console.login(console.issue_ticket(os.geteuid(), None))
            job, row, _ = self.spawn()
            preview = console.privileged("plan", own, {"id": row["id"]})
            self.assertIsNone(job.poll())
            result = console.privileged("execute", own, self.confirm(preview))
            self.assertEqual(result["after"]["summary"]["count"], 0)
            self.assertEqual(job.wait(timeout=4), -signal.SIGTERM)
            _, entries = audit.query(console.db, {"action": "关闭结果"})
            self.assertEqual(len(entries), 1)
            self.assertEqual(entries[0]["actor"], monitor.username(os.geteuid()))

    def test_legacy_listener_stop_only_signals_its_own_pid(self):
        with tempfile.TemporaryDirectory() as path:
            folder = Path(path)
            console = app.Console(folder, "113", local_control=True)
            _, own = console.login(console.issue_ticket(os.geteuid(), None))
            fixture = folder / "serve_ee_sb_ik_candidate.py"
            fixture.write_text("""import socket, sys, time
with socket.socket() as listener:
    listener.bind(("127.0.0.1", int(sys.argv[sys.argv.index("--port") + 1])))
    listener.listen(1)
    print("ready", flush=True)
    time.sleep(40)
""")
            with socket.socket() as reservation:
                reservation.bind(("127.0.0.1", 0))
                port = reservation.getsockname()[1]
            job = subprocess.Popen([sys.executable, "-u", str(fixture), "--port", str(port),
                                    "--checkpoint", "epoch2-step18000.ckpt"], stdout=subprocess.PIPE, text=True)
            sibling = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(40)"])
            self.addCleanup(job.stdout.close)
            self.addCleanup(self.clean, job)
            self.addCleanup(self.clean, sibling)
            self.assertEqual(job.stdout.readline().strip(), "ready")
            identity = monitor.process(job.pid)["id"]
            with self.assertRaisesRegex(Problem, "独立任务边界"):
                console.privileged("plan", own, {"id": identity})
            with self.assertRaisesRegex(Problem, "所选端口"):
                console.privileged("plan-service", own, {"id": identity, "port": port - 1})
            request = {"id": identity, "port": port}
            preview = console.privileged("plan-service", own, request)
            self.assertEqual([p["pid"] for p in preview["before"]["processes"]], [job.pid])
            self.assertIn("IK 候选", preview["name"])
            self.assertIn("仅监听进程", preview["boundary"])

            rows = helper.live_rows()
            rows[job.pid]["nero_fingerprint"] = "changed"
            with mock.patch.object(helper, "live_rows", return_value=rows):
                with self.assertRaisesRegex(Problem, "任务边界"):
                    console.privileged("execute", own, self.confirm(preview))
            self.assertIsNone(job.poll())

            preview = console.privileged("plan-service", own, request)
            finished = console.privileged("execute", own, self.confirm(preview))
            self.assertTrue(finished["after"]["port_release"][str(port)])
            self.assertIsNone(finished["report"])
            self.assertEqual(job.wait(timeout=4), -signal.SIGTERM)
            self.assertIsNone(sibling.poll())
            _, entries = audit.query(console.db, {"action": "关闭结果"}, include_data=True)
            self.assertEqual(entries[0]["data"]["listener_port"], port)

    def test_legacy_listener_rejects_children_and_a_conflicting_port_owner(self):
        root = process_row(20, 1, uid=os.getuid())
        root.update(nero_launch={"arg_port": 6713}, nero_fingerprint="same")
        child = process_row(21, 20, uid=os.getuid())
        with self.assertRaisesRegex(Problem, "仍有子进程"):
            helper.plan_service(root["id"], 6713, {20: root, 21: child}, set())
        with mock.patch.object(monitor, "sockets", return_value=(
            {"a": (6713, "0A"), "b": (6713, "0A")}, {6713}, True
        )), mock.patch.object(monitor, "process_sockets", return_value=([6713], 0, ["a"], {})):
            with self.assertRaisesRegex(Problem, "唯一监听端口"):
                helper.plan_service(root["id"], 6713, {20: root}, set())

    def spawn(self, resistant=False):
        program = """
import os, signal, time
child = os.fork()
if child == 0:
    import sys
    if sys.argv[1] == 'True': signal.signal(signal.SIGTERM, signal.SIG_IGN)
    print('ready', flush=True)
    time.sleep(40)
else:
    os.waitpid(child, 0)
"""
        job = subprocess.Popen([sys.executable, "-c", program, str(resistant)], start_new_session=True,
                               stdout=subprocess.PIPE, text=True)
        self.addCleanup(job.stdout.close)
        self.addCleanup(self.clean, job)
        self.assertEqual(job.stdout.readline().strip(), "ready")
        child = next(row for row in helper.live_rows().values() if row.get("ppid") == job.pid)
        self.addCleanup(self.clean_child, child["pid"], child["id"])
        return job, monitor.process(job.pid), child

    @staticmethod
    def clean(job):
        if job.poll() is None:
            job.kill()
            job.wait(timeout=5)

    @staticmethod
    def clean_child(pid, identity):
        row = monitor.process(pid, detail=False)
        if row and row["id"] == identity and row["state"] not in helper.DEAD:
            fd = os.pidfd_open(pid)
            try:
                current = monitor.process(pid, detail=False)
                if current and current["id"] == identity:
                    signal.pidfd_send_signal(fd, signal.SIGKILL)
            finally:
                os.close(fd)

    def confirm(self, plan, **extra):
        return {"plan": plan["plan"], "reason": "隔离测试", "confirmed_with": "fixture",
                "permission": True, "method": "当面", "typed": f"{plan['mode']} {plan['confirmation_pid']}", **extra}

    def test_real_term_only_changes_the_selected_job(self):
        job, row, child = self.spawn()
        other, _, _ = self.spawn()
        peer = os.getpid()
        # API audit models an enrolled operator different from the workload owner;
        # production cross-UID kernel privileges require the installed root service.
        actor = os.geteuid() + 1
        with mock.patch.object(self.broker, "member", return_value=True):
            plan = self.broker.make_plan({"id": row["id"]}, actor, peer)
            self.assertIsNone(job.poll())
            with self.assertRaises(Problem):
                self.broker.execute({"plan": plan["plan"]}, actor, peer)
            finished = self.broker.execute(self.confirm(plan), actor, peer)
        self.assertEqual(finished["after"]["summary"]["count"], 0)
        self.assertEqual(job.wait(timeout=4), -signal.SIGTERM)
        self.assertIsNone(other.poll())
        exit_row = monitor.process(child["pid"])
        self.assertTrue(exit_row is None or exit_row["state"] == "Z")
        _, records = audit.query(self.broker.db, {}, include_data=True)
        self.assertEqual([record["action"] for record in records], ["关闭结果", "SIGTERM", "关闭请求", "关闭预检"])
        self.assertNotEqual(records[0]["actor"], records[0]["owner"])

    def test_residual_and_force_needs_fresh_confirmation(self):
        job, row, child = self.spawn(resistant=True)
        actor, peer = os.geteuid(), os.getpid()
        plan = self.broker.make_plan({"id": row["id"]}, actor, peer)
        with mock.patch.object(helper, "TERMINATE_WAIT", 1):
            result = self.broker.execute(self.confirm(plan), actor, peer)
        self.assertEqual(job.wait(timeout=4), -signal.SIGTERM)
        self.assertEqual([item["pid"] for item in result["after"]["processes"]], [child["pid"]])
        self.assertIsNotNone(result["report"])
        force = self.broker.make_plan({"report": result["report"]}, actor, peer)
        self.assertEqual(force["mode"], "SIGKILL")
        self.assertEqual(force["confirmation_pid"], child["pid"])
        with self.assertRaises(Problem):
            self.broker.execute(self.confirm(force) | {"permission": False}, actor, peer)
        stopped = self.broker.execute(self.confirm(force), actor, peer)
        self.assertEqual(stopped["after"]["summary"]["count"], 0)
        self.assertEqual(audit.query(self.broker.db, {"action": "SIGKILL"})[0], 1)

    def test_tcp_confirmation_and_port_release(self):
        fixture = Path(__file__).resolve().parents[1] / "scripts" / "smoke-workload.py"
        with subprocess.Popen([sys.executable, str(fixture), "--seconds", "60"],
                              start_new_session=True, stdout=subprocess.PIPE, text=True) as job:
            self.addCleanup(self.clean, job)
            line = next((item for item in iter(job.stdout.readline, "") if "port=" in item), "")
            self.assertIn("port=", line)
            port = int(line.rsplit("=", 1)[1])
            child_pid = int(line.split("child=")[1].split()[0])
            child = monitor.process(child_pid)
            self.addCleanup(self.clean_child, child_pid, child["id"])
            try:
                with socket.create_connection(("127.0.0.1", port), timeout=2):
                    identity = monitor.process(job.pid)["id"]
                    actor, peer = os.geteuid(), os.getpid()
                    for _ in range(15):
                        plan = self.broker.make_plan({"id": identity}, actor, peer)
                        if plan["before"]["summary"]["tcp"]:
                            break
                        time.sleep(.025)
                    self.assertEqual(plan["before"]["summary"]["tcp"], 1)
                    with self.assertRaisesRegex(Problem, "TCP"):
                        self.broker.execute(self.confirm(plan), actor, peer)
                    self.assertIsNone(job.poll())
                    plan = self.broker.make_plan({"id": identity}, actor, peer)
                    result = self.broker.execute(self.confirm(plan, interrupt_connections=True), actor, peer)
                self.assertTrue(result["after"]["port_release"][str(port)])
            finally:
                self.clean(job)

    def test_stale_after_preview_is_logged_and_other_child_survives(self):
        job, row, _ = self.spawn()
        actor, peer = os.geteuid(), os.getpid()
        plan = self.broker.make_plan({"id": row["id"]}, actor, peer)
        with mock.patch.object(helper, "live_rows", return_value={}):
            with self.assertRaises(Problem):
                self.broker.execute(self.confirm(plan), actor, peer)
        self.assertIsNone(job.poll())
        self.assertEqual(audit.query(self.broker.db, {"action": "关闭失败"})[0], 1)
