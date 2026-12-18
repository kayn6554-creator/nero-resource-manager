#!/usr/bin/env python3
"""Verified process broker. Its standalone service runs as root."""
import argparse
import contextlib
import logging
import os
import re
import secrets
import select
import signal
import socket
import stat
import sys
import threading
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import audit
import monitor
from privileged_client import AUTH, CONTROL, DIRECTORY, MAX_REQUEST, Problem, peer, read_line, send
from process_tree import HOST_PROGRAMS, children_index, descendants, summary
from task_classifier import nero_listeners

LOG = logging.getLogger("nero-resource-helper")
SESSION_SECONDS = 8 * 3600
DEAD = {"Z", "X", "x"}
TASK_UNIT = re.compile(r"nero-task-[a-zA-Z0-9_.-]{1,100}\.(?:scope|service)")
IDENTITY = re.compile(r"[0-9a-f-]{36}\.\d{1,10}\.\d{1,22}\.\d{1,10}")
PROTECTED = HOST_PROGRAMS | {
    "sshd-session", "sshd-auth", "systemd-logind", "systemd-userwork", "dbus-daemon",
    "dbus-broker", "gdm", "gdm-session-worker", "node_exporter", "tunnel",
    "ssh", "sftp-server", "scp", "tmux: client", "tmux: server",
}
TERMINATE_WAIT = 12
MAX_TARGETS = 256


def pidfd_ready():
    if not hasattr(os, "pidfd_open") or not hasattr(signal, "pidfd_send_signal"):
        return False
    try:
        with contextlib.ExitStack() as stack:
            fd = os.pidfd_open(os.getpid())
            stack.callback(os.close, fd)
            signal.pidfd_send_signal(fd, 0)
        return True
    except OSError:
        return False


def live_rows():
    return {row["pid"]: row for pid in monitor.pids() if (row := monitor.process(pid, detail=False)) is not None}


def ancestry(pid, rows):
    found = set()
    while pid in rows and pid not in found:
        found.add(pid)
        pid = rows[pid].get("ppid")
    return found


def unsafe(row, protected):
    if row["pid"] in protected or row.get("state") in DEAD:
        return True
    if (not monitor.ordinary(row.get("uid")) or row.get("privileged") or row.get("access") != "ok"
            or not row.get("exe_fingerprint") or row.get("own_entry")):
        return True
    return (row.get("exe_name") in PROTECTED or row.get("comm") in PROTECTED or
            row.get("exe_name", "").startswith(("sshd", "systemd-", "tmux")) or
            (row.get("pid") == row.get("sid") and row.get("exe_name") in HOST_PROGRAMS))


def stamp(row):
    return tuple(row.get(key) for key in ("id", "euid", "privileged", "pgid", "sid", "cg_raw",
                                          "exe_name", "exe_fingerprint"))


def task_domain(root, members, rows):
    path = root["unit_path"]
    independent = bool(path and TASK_UNIT.fullmatch(path.rsplit("/", 1)[-1])
                       and f"/user-{root['uid']}.slice/" in path)
    if independent:
        scoped = [row for row in rows.values() if row.get("unit_path") == path or
                  (row.get("unit_path") or "").startswith(path + "/")]
        domain = {"type": "cgroup", "path": path}
    elif root["pgid"] == root["pid"] and root.get("cg_raw"):
        scoped = [row for row in rows.values() if row.get("pgid") == root["pgid"]]
        if any(row.get("sid") != root["sid"] or row.get("cg_raw") != root["cg_raw"] for row in scoped):
            raise Problem(409, "进程组、会话或 cgroup 不一致")
        domain = {"type": "pgrp", "pgid": root["pgid"], "sid": root["sid"], "cg_raw": root["cg_raw"]}
    else:
        raise Problem(409, "无法确认独立任务边界。请用专用 nero-task 单元或独立进程组启动。")
    scoped = [row for row in scoped if row.get("state") not in DEAD]
    if {row["id"] for row in scoped} != {row["id"] for row in members}:
        raise Problem(409, "任务边界与真实进程树不一致，可能包含其他程序或逃逸子进程")
    return domain


def resolve_target(identity, rows):
    if not isinstance(identity, str) or not IDENTITY.fullmatch(identity):
        raise Problem(400, "需要有效的进程实例标识")
    root = rows.get(int(identity.split(".")[1]))
    if not root or root["id"] != identity or root.get("state") in DEAD:
        raise Problem(409, "任务已退出、PID 已变化或身份不可读取")
    return root


def plan_members(identity, rows, protected):
    root = resolve_target(identity, rows)
    members = [row for row in descendants(root, children_index(rows.values())) if row.get("state") not in DEAD]
    if not 1 <= len(members) <= MAX_TARGETS:
        raise Problem(409, "目标任务规模超过可核对范围")
    if any(unsafe(row, protected) or row["uid"] != root["uid"] or row.get("euid") != root["uid"]
           for row in members):
        raise Problem(403, "任务中含系统、登录、管理台、跨 UID 或无法读取的进程")
    if any(row.get("ticks", 0) < root["ticks"] for row in members):
        raise Problem(409, "进程启动时间与当前进程树不一致")
    if any(row.get("access") == "unreadable" or row.get("uid") is None for row in rows.values()):
        raise Problem(409, "存在无法核对身份的进程，暂不能确认整体任务边界")
    return root, members, task_domain(root, members, rows)


def plan_service(identity, port, rows, protected):
    """A separate scope for one verified NERO listener in a shared shell group."""
    if type(port) is not int or not 1 <= port <= 65535:
        raise Problem(400, "需要明确选择监听端口")
    root = resolve_target(identity, rows)
    if unsafe(root, protected) or root.get("uid") != root.get("euid"):
        raise Problem(403, "该进程受保护或无法核对账号")
    config = root.get("nero_launch")
    fingerprint = root.get("nero_fingerprint")
    if not config or config["arg_port"] != port or not fingerprint:
        raise Problem(409, "服务启动参数与所选端口不符，无法只关闭该监听进程")
    if any(row.get("ppid") == root["pid"] and row.get("state") not in DEAD for row in rows.values()):
        raise Problem(409, "监听进程仍有子进程。请按完整任务关闭或用原启动方式处理。")
    entries, _, network_ok = monitor.sockets()
    ports, _, owned, _ = monitor.process_sockets(root["pid"], entries) if network_ok else (None,) * 4
    port_inodes = {inode for inode, (number, state) in entries.items() if number == port and state == "0A"}
    if ports != [port] or not owned or set(owned) != port_inodes:
        raise Problem(409, "无法核对唯一监听端口与进程的归属，未发送信号")
    return root, [root], {"type": "service", "port": port,
                          "inodes": sorted(port_inodes), "fingerprint": fingerprint}


def validate_text(obj, key, *, required=True, maximum=240):
    value = obj.get(key, "")
    if not isinstance(value, str) or len(value) > maximum or any(ord(ch) < 32 for ch in value):
        raise Problem(400, f"字段格式错误：{key}")
    value = value.strip()
    if not value and required:
        raise Problem(400, f"需要填写：{key}")
    return value


def confirmation(obj, pid, mode):
    if obj.get("permission") is not True or obj.get("typed") != f"{mode} {pid}":
        raise Problem(400, f"需要勾选线下授权声明并输入 {mode} {pid}")
    if obj.get("method") not in {"当面", "电话", "语音"}:
        raise Problem(400, "请选择线下确认方式")
    return {"reason": validate_text(obj, "reason"), "confirmed_with": validate_text(obj, "confirmed_with", maximum=100),
            "method": obj["method"], "note": validate_text(obj, "note", required=False, maximum=500),
            "confirmed_at": time.time(), "confirmation_source": "操作人声明"}


class Broker:
    def __init__(self, args, *, owner_uid=None):
        self.web_uid = args.web_uid
        if owner_uid is not None and (owner_uid != os.geteuid() or not monitor.ordinary(owner_uid)):
            raise ValueError("Local control must be limited to the current ordinary Linux UID")
        self.owner_uid = owner_uid
        self.node = args.node
        self.members_file = args.members
        self.db = args.state / "audit.sqlite3"
        audit.migrate(self.db, self.node)
        audit.reconcile_interruptions(self.db)
        self.lock = threading.RLock()
        self.stop_lock = threading.Lock()
        self.sessions = {}
        self.plans = {}
        self.previous = {}
        self.web_processes = {}
        self.cached = None
        self.sampler = monitor.Sampler()

    def member(self, uid):
        if self.owner_uid is not None:
            return uid == self.owner_uid
        if not monitor.ordinary(uid):
            return False
        if uid == self.web_uid:
            return True
        try:
            info = self.members_file.lstat()
            if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
                return False
            user = monitor.username(uid)
            return user in {line.split("#", 1)[0].strip() for line in self.members_file.read_text().splitlines()}
        except OSError:
            return False

    def sampling(self):
        gpu = monitor.GPUProbe()
        while True:
            try:
                data = self.sampler.collect(gpu.latest)
                self.cached = data
            except Exception:
                LOG.exception("Background inventory failed; keeping previous sample")
            time.sleep(4)

    def sweep(self, now):
        self.sessions = {key: row for key, row in self.sessions.items() if row[1] > now}
        self.plans = {key: row for key, row in self.plans.items() if row["until"] > now}
        self.previous = {key: row for key, row in self.previous.items() if row["until"] > now}

    def auth(self, uid, obj):
        if obj != {"op": "issue"} or not self.member(uid):
            raise Problem(403, "Linux 用户未加入特权操作名单")
        with self.lock:
            now = time.monotonic()
            self.sweep(now)
            if sum(value[0] == uid for value in self.sessions.values()) >= 24:
                raise Problem(429, "此账号登录会话过多，请稍后再试")
            grant = secrets.token_urlsafe(32)
            self.sessions[grant] = (uid, now + 120, False)
        return {"grant": grant}

    def identity(self, obj, claim=False):
        grant = obj.get("grant")
        if not isinstance(grant, str) or len(grant) > 64:
            raise Problem(403, "当前登录没有特权代理凭证，请从 SSH 重新获取链接")
        with self.lock:
            saved = self.sessions.get(grant)
            if not saved or saved[1] <= time.monotonic() or not self.member(saved[0]):
                raise Problem(403, "特权代理凭证过期或账号已移出名单，请重新登录")
            if claim:
                if saved[2] or type(obj.get("uid")) is not int or obj["uid"] != saved[0]:
                    raise Problem(403, "特权凭证与 SSH 会话不匹配")
                self.sessions[grant] = (saved[0], time.monotonic() + SESSION_SECONDS, True)
            elif not saved[2]:
                raise Problem(403, "特权凭证尚未绑定 SSH 会话")
            return saved[0]

    def protected(self, rows, peer_pid):
        with self.lock:
            self.web_processes = {pid: identity for pid, identity in self.web_processes.items()
                                  if rows.get(pid, {}).get("id") == identity}
            if peer_pid in rows:
                self.web_processes[peer_pid] = rows[peer_pid]["id"]
            result = {1, os.getpid()}
            for pid in self.web_processes:
                result.update(ancestry(pid, rows))
        return result

    def evidence(self, members, *, gpu_sample=None, fresh_network=False):
        cached = {row["id"]: row for row in (self.cached or {}).get("processes", [])}
        entries, _, network_ok = monitor.sockets() if fresh_network else ({}, set(), False)
        if gpu_sample is not None:
            _, allocations, _, apps_ok = gpu_sample
        result = []
        for row in members:
            measured = cached.get(row["id"], {})
            ports, tcp, _, connections = monitor.process_sockets(row["pid"], entries) if network_ok else (None,) * 4
            if not fresh_network:
                ports = measured.get("ports")
                tcp = measured.get("tcp")
            clients = ([inode for inode, port in connections.items() if port in (ports or [])]
                       if connections is not None else None)
            result.append({**{key: row.get(key) for key in ("id", "pid", "ppid", "user", "state", "started", "comm", "rss")},
                           "cpu": measured.get("cpu"), "read_rate": measured.get("read_rate"),
                           "write_rate": measured.get("write_rate"), "ports": ports, "tcp": tcp,
                           "client_ids": clients if fresh_network else measured.get("client_ids"),
                           "gpu": (allocations.get(row["pid"], []) if apps_ok else None)
                                  if gpu_sample is not None else measured.get("gpu")})
        return {"at": time.time(), "sampled_at": (self.cached or {}).get("timestamp"),
                "summary": summary(result), "processes": result}

    def write(self, plan, action, **data):
        root = plan["root"]
        with audit.transaction(self.db) as db:
            add = {**plan.get("confirmation", {}), "request_id": plan.get("request_id"),
                   "identity": root["id"], "pid": root["pid"], "confirmation_pid": plan["confirmation_pid"],
                   "signal": plan["mode"], "scope": plan["domain"]["type"],
                   "listener_port": plan["domain"].get("port"), **data}
            audit.add_event(db, audit.event(self.node, monitor.username(plan["actor"]),
                                            root["user"], plan["name"], action, **add))

    def check_owner_scope(self, actor, members):
        if self.owner_uid is not None and (
            actor != self.owner_uid or any(row["uid"] != self.owner_uid for row in members)
        ):
            raise Problem(403, "无需 sudo 模式仅支持当前后台账号自己名下的任务")

    def make_plan(self, obj, actor, peer_pid, *, single_service=False):
        if not pidfd_ready():
            raise Problem(503, "当前 113 内核或代理 Python 无法使用 pidfd，停止功能已禁用")
        rows = live_rows()
        protected = self.protected(rows, peer_pid)
        report = obj.get("report")
        if single_service and report is not None:
            raise Problem(400, "单服务预检仅支持针对实际监听进程的 SIGTERM")
        if report is None:
            if single_service:
                port = obj.get("port")
                root, members, domain = plan_service(obj.get("id"), port, rows, protected)
                service = nero_listeners(root["nero_launch"], [port])[0]
                name = f"{service['name']} · :{port}"
                if not service["verified"]:
                    name = f"{name}（需核对）"
            else:
                root, members, domain = plan_members(obj.get("id"), rows, protected)
                name = validate_text(obj, "name", required=False, maximum=100) or root["comm"]
            mode = "SIGTERM"
        else:
            if not isinstance(report, str):
                raise Problem(400, "残留记录格式错误")
            with self.lock:
                saved = self.previous.get(report)
            if not saved or saved["until"] < time.monotonic() or saved["actor"] != actor:
                raise Problem(409, "残留记录不可用或已过期")
            root, domain, name = saved["root"], saved["domain"], saved["name"]
            members = self.force_members(saved["verified"], rows, protected)
            mode = "SIGKILL"
        self.check_owner_scope(actor, members)
        plan_id = secrets.token_urlsafe(24)
        before = self.evidence(members, fresh_network=True)
        confirm_pid = root["pid"] if mode == "SIGTERM" else min(row["pid"] for row in members)
        plan = {"preview": before, "confirmation_pid": confirm_pid, "until": time.monotonic() + 120, "actor": actor, "root": root, "domain": domain,
                "name": name, "mode": mode, "verified": {row["id"]: stamp(row) for row in members}}
        with self.lock:
            self.sweep(time.monotonic())
            if sum(value["actor"] == actor for value in self.plans.values()) >= 24:
                raise Problem(429, "停止预览过多，请稍后再试")
            self.plans[plan_id] = plan
        self.write(plan, "关闭预检" if report is None else "强制关闭预检",
                   before=before, result="只读预检，未发送信号")
        boundary = {"cgroup": "专用 cgroup", "pgrp": "独立进程组",
                    "service": f"仅监听进程 PID {root['pid']} / :{domain.get('port')}"}
        return {"plan": plan_id, "identity": root["id"], "pid": root["pid"], "user": root["user"],
                "name": name, "mode": mode, "boundary": boundary[domain["type"]],
                "before": before, "confirmation_pid": confirm_pid, "expires_in": 120}

    def force_members(self, verified, rows, protected):
        found = {row["id"]: row for row in rows.values() if row["id"] in verified and row.get("state") not in DEAD}
        if not found:
            raise Problem(409, "已核实的残留进程均已退出")
        if any(unsafe(row, protected) or stamp(row) != verified[identity] for identity, row in found.items()):
            raise Problem(409, "残留进程身份或范围已经变化")
        return list(found.values())

    def remaining(self, plan, observed, rows):
        chosen = plan["verified"]
        domain = plan["domain"]
        result = []
        for row in rows.values():
            if row.get("state") in DEAD:
                continue
            if domain["type"] == "cgroup":
                path = row.get("unit_path") or ""
                same_scope = path == domain["path"] or path.startswith(domain["path"] + "/")
            elif domain["type"] == "pgrp":
                same_scope = (row.get("pgid") == domain["pgid"] and row.get("sid") == domain["sid"]
                              and row.get("cg_raw") == domain["cg_raw"])
            else:
                same_scope = False
            if row["id"] in chosen or same_scope or row["id"] in observed:
                result.append(row)
        return result

    def watch(self, timeout, plan, fd_map):
        poll = select.poll()
        for fd in fd_map.values():
            poll.register(fd, select.POLLIN)
        deadline = time.monotonic() + timeout
        observed = set()
        pending = set(fd_map.values())
        while pending and time.monotonic() < deadline:
            for fd, _ in poll.poll(min(400, max(0, int((deadline - time.monotonic()) * 1000)))):
                poll.unregister(fd)
                pending.discard(fd)
            rows = live_rows()
            # A descendant seen after the signal is reported even if it leaves the original group.
            tracked = [row for row in rows.values() if row["id"] in plan["verified"] or row["id"] in observed]
            index = children_index(rows.values())
            for row in tracked:
                observed.update(child["id"] for child in descendants(row, index) if child["id"] != row["id"])
        return observed

    def execute(self, obj, actor, peer_pid):
        key = obj.get("plan")
        if not isinstance(key, str):
            raise Problem(400, "缺少关闭预检")
        if not self.stop_lock.acquire(blocking=False):
            raise Problem(409, "已有停止操作正在执行，请稍后重试")
        try:
            with self.lock:
                plan = self.plans.get(key)
                if not plan or plan["actor"] != actor or plan["until"] < time.monotonic():
                    raise Problem(409, "关闭预检已失效，请重新核对")
                plan["confirmation"] = confirmation(obj, plan["confirmation_pid"], plan["mode"])
                plan["confirmation"]["interrupt_connections"] = obj.get("interrupt_connections") is True
                self.plans.pop(key)
            plan["request_id"] = secrets.token_hex(16)
            self.write(plan, "关闭请求" if plan["mode"] == "SIGTERM" else "强制关闭请求",
                       targets=list(plan["verified"]), before=plan["preview"], result="待复核")
            try:
                return self.send_signals(plan, peer_pid)
            except Exception as error:
                if isinstance(error, Problem):
                    LOG.info("Stop request %s rejected: %s", plan["request_id"], error)
                else:
                    LOG.exception("Stop operation failed (request %s)", plan["request_id"])
                result = str(error) if isinstance(error, Problem) else "代理执行异常，详情见服务日志"
                self.write(plan, "关闭失败", before=plan["preview"], result=result)
                if isinstance(error, Problem):
                    raise
                raise Problem(503, result) from error
        finally:
            self.stop_lock.release()

    def send_signals(self, plan, peer_pid):
        rows = live_rows()
        protected = self.protected(rows, peer_pid)
        graceful = plan["mode"] == "SIGTERM"
        single_listener = plan["domain"]["type"] == "service"

        def recheck(current_rows, current_protected):
            identity = plan["root"]["id"]
            if single_listener:
                return plan_service(identity, plan["domain"]["port"], current_rows, current_protected)
            return plan_members(identity, current_rows, current_protected)

        if graceful:
            _, members, domain = recheck(rows, protected)
            if domain != plan["domain"]:
                raise Problem(409, "任务边界在预检后已经变化")
        else:
            members = self.force_members(plan["verified"], rows, protected)
        self.check_owner_scope(plan["actor"], members)
        if {row["id"]: stamp(row) for row in members} != plan["verified"]:
            raise Problem(409, "进程集合或身份在预检之后发生变化")
        before = self.evidence(members, fresh_network=True)
        if before["summary"]["tcp"] != 0 and not plan["confirmation"]["interrupt_connections"]:
            raise Problem(409, "任务存在已建立的 TCP 连接或连接数未知；请重新预检并明确确认允许中断")
        if not self.member(plan["actor"]):
            raise Problem(403, "操作人已经移出权限名单")
        op = signal.SIGTERM if graceful else signal.SIGKILL
        with contextlib.ExitStack() as stack:
            handles = {}
            for row in members:
                fd = os.pidfd_open(row["pid"])
                stack.callback(os.close, fd)
                handles[row["id"]] = fd
            verified_rows = live_rows()
            if graceful:
                _, checked, domain = recheck(verified_rows, self.protected(verified_rows, peer_pid))
                if domain != plan["domain"] or {row["id"]: stamp(row) for row in checked} != plan["verified"]:
                    raise Problem(409, "锁定进程后，任务集合再次变化")
            else:
                checked = self.force_members(plan["verified"], verified_rows, self.protected(verified_rows, peer_pid))
                if len(checked) != len(members):
                    raise Problem(409, "残留集合已变化，请重新预检")
            self.write(plan, plan["mode"], before=before, result="已锁定目标，开始逐个发信号")
            sent = []
            skipped = []
            touched = {}
            for row in members:
                current = monitor.process(row["pid"], detail=False)
                if (not current or unsafe(current, protected) or stamp(current) != stamp(row)
                        or (single_listener and current.get("nero_fingerprint") != plan["domain"]["fingerprint"])):
                    skipped.append(row["pid"])
                    continue
                try:
                    signal.pidfd_send_signal(handles[row["id"]], op)
                    touched[row["id"]] = handles[row["id"]]
                    sent.append(row["pid"])
                except OSError as error:
                    skipped.append(row["pid"])
                    LOG.warning("Signal failed for verified PID %d, errno=%s", row["pid"], error.errno)
            observed = self.watch(TERMINATE_WAIT if graceful else 5, plan, touched)
        remaining = self.remaining(plan, observed, live_rows())
        gpu_sample = monitor.gpu_inventory()
        after = self.evidence(remaining, fresh_network=True, gpu_sample=gpu_sample)
        _, ports, network_ok = monitor.sockets()
        after["port_release"] = {str(port): port not in ports if network_ok else None
                                 for port in before["summary"]["ports"]}
        _, allocation, _, ok = gpu_sample
        after["original_pid_gpu_reported"] = [row["pid"] for row in members if row["pid"] in allocation] if ok else None
        if single_listener:
            message = "监听进程或其新出现的子进程仍在运行" if remaining else "已核对的监听进程已退出"
        else:
            message = "任务范围内仍检测到残留进程" if remaining else "核对的任务进程已退出"
        if skipped:
            message += "，部分进程已变化或未能发送信号"
        self.write(plan, "关闭超时／发现残留" if graceful and remaining else "关闭结果",
                   result=message, before=before, after=after, sent=sent, skipped=skipped)
        report = None
        if graceful and remaining and not single_listener:
            verified = {row["id"]: stamp(row) for row in remaining if row["id"] in plan["verified"]
                        and stamp(row) == plan["verified"][row["id"]] and not unsafe(row, protected)}
            if verified:
                report = secrets.token_urlsafe(24)
                with self.lock:
                    self.previous[report] = {**plan, "until": time.monotonic() + 600, "verified": verified}
        return {"message": message, "after": after, "report": report}

    def control(self, pid, uid, obj):
        if uid != self.web_uid:
            raise Problem(403, "拒绝非管理台服务账号")
        op = obj.get("op")
        if op == "snapshot":
            snapshot = self.cached
            if snapshot is None:
                raise Problem(503, "代理正在采集首个样本")
            return {"snapshot": snapshot, "stop_supported": pidfd_ready()}
        if op == "events":
            cursor = obj.get("cursor")
            if type(cursor) is not int or not 0 <= cursor < 2**63:
                raise Problem(400, "无效审计游标")
            return {"events": audit.changes(self.db, cursor)}
        if op == "claim":
            return {"claimed": self.identity(obj, claim=True)}
        if op in {"plan", "plan-service", "execute"}:
            actor = self.identity(obj)
            if op == "execute":
                return self.execute(obj, actor, pid)
            return self.make_plan(obj, actor, pid, single_service=op == "plan-service")
        raise Problem(404, "代理接口不存在")


def bind(path, mode, gid=0):
    path.unlink(missing_ok=True)
    listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    listener.bind(str(path))
    os.chown(path, 0, gid)
    path.chmod(mode)
    listener.listen(24)
    return listener


def serve(listener, broker, control, slots):
    def handle(conn):
        with conn:
            try:
                conn.settimeout(3)
                pid, uid, _ = peer(conn)
                if control and uid != broker.web_uid:
                    raise Problem(403, "拒绝非管理台服务账号")
                obj = read_line(conn, MAX_REQUEST)
                result = broker.control(pid, uid, obj) if control else broker.auth(uid, obj)
                send(conn, result)
            except (ValueError, UnicodeError):
                with contextlib.suppress(OSError):
                    send(conn, {"status": 400, "error": "请求内容无效"})
            except Problem as error:
                with contextlib.suppress(OSError):
                    send(conn, {"status": error.status, "error": str(error)})
            except OSError as error:
                LOG.warning("Local socket operation failed: %s", error)
            except Exception:
                LOG.exception("Helper request failed")
                with contextlib.suppress(OSError):
                    send(conn, {"status": 503, "error": "代理读取或写入失败"})
            finally:
                slots.release()
    while True:
        conn, _ = listener.accept()
        if not slots.acquire(blocking=False):
            conn.close()
            continue
        threading.Thread(target=handle, args=(conn,), daemon=True).start()


def main():
    if os.geteuid():
        raise SystemExit("The broker must be installed and executed by the host administrator")
    os.umask(0o077)
    logging.basicConfig(level=logging.INFO)
    parser = argparse.ArgumentParser()
    parser.add_argument("--web-uid", required=True, type=int)
    parser.add_argument("--web-gid", required=True, type=int)
    parser.add_argument("--node", default="113")
    parser.add_argument("--members", default="/etc/nero-resource-helper/members.txt", type=Path)
    parser.add_argument("--state", default="/var/lib/nero-resource-helper", type=Path)
    args = parser.parse_args()
    if not monitor.ordinary(args.web_uid) or args.web_gid <= 0:
        raise SystemExit("Web service must use an ordinary non-root Linux account")
    for path in (DIRECTORY, args.state):
        info = path.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid or info.st_mode & 0o022:
            raise SystemExit(f"Unsafe broker directory: {path}")
    broker = Broker(args)
    threading.Thread(target=broker.sampling, daemon=True).start()
    with bind(AUTH, 0o666) as auth, bind(CONTROL, 0o660, args.web_gid) as control:
        threading.Thread(target=serve, args=(auth, broker, False, threading.BoundedSemaphore(12)), daemon=True).start()
        LOG.info("Ready; web uid %d; pidfd available: %s", args.web_uid, pidfd_ready())
        serve(control, broker, True, threading.BoundedSemaphore(16))


if __name__ == "__main__":
    main()
