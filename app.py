#!/usr/bin/env python3
"""Loopback-only resource console with optional same-UID process management."""
import argparse
import fcntl
import json
import math
import os
import re
import secrets
import socket
import sqlite3
import stat
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from types import SimpleNamespace
from urllib.parse import parse_qs, urlsplit

import audit
import ai_origin
import background_review
import monitor
import process_tree
import task_registry
from login import check_login_directory, socket_directory
from privileged_client import Problem, call, peer, read_line
from helper.resource_helper import Broker, pidfd_ready

ROOT = Path(__file__).resolve().parent
HOST_PATTERN = re.compile(r"(?:127\.0\.0\.1|localhost)(?::[1-9][0-9]{0,4})?")
SESSION_SECONDS = 8 * 3600
STATIC = {
    "/": ("index.html", "text/html; charset=utf-8"),
    "/app.js": ("app.js", "text/javascript; charset=utf-8"),
    "/rack.js": ("rack.js", "text/javascript; charset=utf-8"),
    "/style.css": ("style.css", "text/css; charset=utf-8"),
}


class Console:
    def __init__(self, state, node, local_control=False):
        self.state = state
        self.node = node
        self.db = state / "console.sqlite3"
        audit.migrate(self.db, node)
        self.auth_lock = threading.Lock()
        self.sync_lock = threading.Lock()
        self.write_lock = threading.Lock()
        self.tickets = {}
        self.sessions = {}
        self.latest = None
        self.sample_local = monitor.Sampler()
        self.gpu_local = None
        self.activity = task_registry.Activity()
        self.ai_previous = {}
        self.helper_ready = False
        self.stop_supported = False
        self.local_broker = None
        local_state = state / "local-control"
        self.local_audit = local_state / "audit.sqlite3"
        if local_control:
            local_state.mkdir(mode=0o700, exist_ok=True)
            scope = local_state.lstat()
            if (not stat.S_ISDIR(scope.st_mode) or scope.st_uid != monitor.UID
                    or stat.S_IMODE(scope.st_mode) != 0o700):
                raise RuntimeError(f"本账号操作目录必须由当前用户持有且权限为 700：{local_state}")
            self.local_broker = Broker(SimpleNamespace(
                web_uid=monitor.UID, node=node, members=state / "members.txt", state=local_state
            ), owner_uid=monitor.UID)

    def allowed(self, actor):
        if actor == monitor.username(monitor.UID):
            return True
        try:
            return actor in {line.split("#", 1)[0].strip()
                             for line in (self.state / "members.txt").read_text().splitlines()}
        except OSError:
            return False

    def issue_ticket(self, uid, grant):
        actor = monitor.username(uid)
        if not self.allowed(actor):
            raise Problem(403, "当前 Linux 用户还未加入管理台")
        claimed = None
        if self.local_broker:
            claimed = uid == monitor.UID
        elif isinstance(grant, str) and len(grant) <= 64:
            try:
                result = call("claim", {"grant": grant, "uid": uid}, timeout=3)
                if result.get("claimed") == uid:
                    claimed = grant
            except Problem:
                pass
        with self.auth_lock:
            now = time.monotonic()
            self.tickets = {key: item for key, item in self.tickets.items() if item[1] > now}
            if sum(item[0] == actor for item in self.tickets.values()) >= 12:
                raise Problem(429, "此账号待领取的登录链接过多")
            ticket = secrets.token_urlsafe(32)
            self.tickets[ticket] = (actor, now + 120, claimed)
            return ticket

    def login(self, ticket):
        if not isinstance(ticket, str):
            raise Problem(400, "登录链接格式错误")
        with self.auth_lock:
            now = time.monotonic()
            item = self.tickets.pop(ticket, None)
            if not item or item[1] <= now or not self.allowed(item[0]):
                raise Problem(401, "登录链接已使用、失效或当前账号无访问权限")
            self.sessions = {key: saved for key, saved in self.sessions.items() if saved[1] > now}
            token = secrets.token_urlsafe(32)
            session = (item[0], now + SESSION_SECONDS, item[2])
            self.sessions[token] = session
            return token, session

    def session(self, token):
        with self.auth_lock:
            current = self.sessions.get(token)
            if current and current[1] > time.monotonic() and self.allowed(current[0]):
                return current
            self.sessions.pop(token, None)
            return None

    def sync_source(self, source, read):
        for _ in range(4):
            with audit.transaction(self.db) as db:
                row = db.execute("SELECT seq FROM sync_cursor WHERE source=?", (source,)).fetchone()
            cursor = row[0] if row else 0
            events = read(cursor)
            if not events:
                return
            with audit.transaction(self.db) as db:
                for event in events:
                    audit.add_event(db, event)
                db.execute("""INSERT INTO sync_cursor (source,seq) VALUES (?,?)
                              ON CONFLICT(source) DO UPDATE SET seq=excluded.seq""", (source, events[-1]["seq"]))
            if len(events) < 40:
                return

    def sync_events(self):
        with self.sync_lock:
            if self.local_audit.is_file():
                self.sync_source("local-control", lambda cursor: audit.changes(self.local_audit, cursor))
            if not self.local_broker and self.helper_ready:
                self.sync_source("helper", lambda cursor: call("events", {"cursor": cursor}, timeout=4)["events"])

    def sample(self):
        if self.local_broker:
            if self.gpu_local is None:
                self.gpu_local = monitor.GPUProbe()
            sample = self.sample_local.collect(self.gpu_local.latest)
            self.local_broker.cached = sample
            self.helper_ready = True
            self.stop_supported = pidfd_ready()
            return sample, "local-control"
        try:
            response = call("snapshot", timeout=3)
            self.helper_ready = True
            self.stop_supported = response["stop_supported"]
            return response["snapshot"], "helper"
        except Problem:
            self.helper_ready = self.stop_supported = False
            old = self.latest
            if old and old["source"] == "helper" and time.time() - old["timestamp"] < 14:
                return None, "helper"
            if self.gpu_local is None:
                self.gpu_local = monitor.GPUProbe()
            return self.sample_local.collect(self.gpu_local.latest), "local"

    def collect(self):
        while True:
            try:
                sample, source = self.sample()
                if sample is None:
                    time.sleep(2)
                    continue
                markers = ai_origin.recent_markers(self.state, monitor.BOOT_ID, sample["processes"])
                annotated = ai_origin.annotate(sample["processes"], markers, self.ai_previous)
                self.ai_previous = {row["id"]: row["ai_origin"] for row in annotated if row["ai_origin"]}
                sample = {**sample, "processes": annotated}
                groups = process_tree.group_tasks(sample["processes"])
                activity = self.activity.update(groups, sample, time.time())
                background = background_review.describe(annotated, groups, background_review.tmux_panes(),
                                                        monitor.UID, sample["timestamp"])
                self.latest = {**sample, "source": source, "groups": groups, "activity": activity,
                               "background": background}
                if self.helper_ready or self.local_audit.is_file():
                    try:
                        self.sync_events()
                    except Problem as error:
                        print(f"审计同步暂不可用：{error}", flush=True)
            except Exception as error:
                print(f"采集异常，保留上一次结果：{type(error).__name__}: {error}", flush=True)
            time.sleep(4)

    def tasks(self, sample):
        records, legacy = task_registry.load(self.db)
        with audit.transaction(self.db) as db:
            rows = db.execute("""SELECT action,at,data FROM audit_events
                WHERE at > ? AND action IN ('关闭请求','强制关闭请求','关闭结果','关闭超时／发现残留','关闭失败')
                ORDER BY seq DESC LIMIT 500""", (time.time() - 7 * 86400,))
            current = {}
            residual = set()
            seen = set()
            for row in rows:
                detail = json.loads(row["data"])
                key = detail.get("request_id")
                if not key or key in seen:
                    continue
                seen.add(key)
                identity = detail.get("identity")
                if row["action"] in {"关闭请求", "强制关闭请求"} and time.time() - row["at"] < 45:
                    current.setdefault(identity, "停止中")
                if row["action"] == "关闭超时／发现残留":
                    residual.update(item["id"] for item in (detail.get("after") or {}).get("processes", []))
        identity_by_pid = {row["pid"]: row["id"] for row in sample["processes"]}
        tasks = []
        now = time.time()
        for task in sample["groups"]:
            record = task_registry.record_for(task, records, legacy)
            phase, basis = sample["activity"].get(task["id"], ("待采集", "等待下一个样本"))
            if any(identity_by_pid[pid] in residual for pid in task["pids"]):
                phase, basis = "异常残留", "最近关闭记录关联的进程仍然存在"
            if (record and record.get("deadline") and record["deadline"] < now
                    and phase != "异常残留"):
                phase, basis = "超出预计时间", "超过登记的预计结束时间；" + basis
            if task["id"] in current:
                phase, basis = current[task["id"]], "后端已收到关闭请求"
            info = sample.get("background", {}).get(task["id"], {})
            origins = list(task.get("ai_origins", ()))
            manual = task_registry.manual_origin(record)
            if manual:
                origins.append(manual)
            tasks.append({**task, "record": record, "phase": phase, "activity_basis": basis,
                          "ai_origins": origins, "tmux": info.get("tmux", []),
                          "review_reasons": background_review.review_reasons(task, info, phase, record, now)})
        return tasks

    def inventory(self, session):
        sample = self.latest
        if not sample:
            return {"waiting": True, "node": self.node, "actor": session[0]}
        visible = {key: value for key, value in sample.items() if key not in {"groups", "activity", "background"}}
        return {**visible, "jobs": self.tasks(sample), "node": self.node, "actor": session[0],
                "helper_ready": self.helper_ready, "stop_supported": self.stop_supported,
                "stop_authorized": bool(session[2]),
                "stop_owner_uid": monitor.UID if self.local_broker else None,
                "stop_owner": monitor.username(monitor.UID) if self.local_broker else None,
                "stale": time.time() - sample["timestamp"] > 14}

    def register(self, actor, payload):
        with self.write_lock:
            sample = self.latest
            if not sample or time.time() - sample["timestamp"] > 14:
                raise Problem(503, "当前采集数据已过期")
            task = next((job for job in self.tasks(sample) if job["id"] == payload.get("id")), None)
            if not task:
                raise Problem(409, "任务不存在或已经退出")
            task_registry.register(self.db, self.node, task, actor, payload)
        return {"message": "任务登记已保存"}

    def privileged(self, op, session, payload):
        if self.local_broker:
            if session[2] is not True:
                raise Problem(403, "无需 sudo 模式只允许后台账号本人停止自己的任务")
        elif not session[2]:
            raise Problem(403, "当前登录无特权代理凭证，请检查两处成员名单并通过 SSH 重新登录")
        data = {key: payload[key] for key in ("id", "name", "report", "plan", "port", "reason",
                "confirmed_with", "method", "note", "permission", "typed", "interrupt_connections") if key in payload}
        if op == "plan" and "report" not in data and "id" in data and self.latest:
            target = next((task for task in self.tasks(self.latest) if task["id"] == data["id"]), None)
            if target:
                data["name"] = target["record"]["name"] if target["record"] else target["name"]
        try:
            if self.local_broker:
                if op in {"plan", "plan-service"}:
                    return self.local_broker.make_plan(data, monitor.UID, os.getpid(),
                                                       single_service=op == "plan-service")
                return self.local_broker.execute(data, monitor.UID, os.getpid())
            return call(op, {**data, "grant": session[2]}, timeout=50 if op == "execute" else 12)
        finally:
            if op in {"plan", "plan-service", "execute"}:
                try:
                    self.sync_events()
                except (Problem, OSError, sqlite3.Error) as error:
                    print(f"审计同步暂不可用：{error}", flush=True)


def serve_login(listener, console):
    def respond(conn):
        with conn:
            try:
                conn.settimeout(1)
                _, uid, _ = peer(conn)
                try:
                    payload = read_line(conn, 512)
                except (OSError, ValueError):
                    payload = {}
                reply = {"ticket": console.issue_ticket(uid, payload.get("grant"))}
            except Problem as error:
                reply = {"error": str(error)}
            except OSError:
                return
            try:
                conn.sendall(json.dumps(reply, ensure_ascii=False).encode() + b"\n")
            except OSError:
                pass
    slots = threading.BoundedSemaphore(12)
    def bounded(conn):
        try:
            respond(conn)
        finally:
            slots.release()
    while True:
        try:
            conn, _ = listener.accept()
        except OSError:
            return
        if slots.acquire(blocking=False):
            threading.Thread(target=bounded, args=(conn,), daemon=True).start()
        else:
            conn.close()


def filters(query):
    fields = {}
    for name in ("actor", "owner", "action", "task", "from", "to"):
        value = query.get(name, [""])[0].strip()
        if len(value) > 100:
            raise Problem(400, "筛选字段过长")
        if not value:
            continue
        if name in {"from", "to"}:
            try:
                value = float(value)
                if not math.isfinite(value) or not 0 <= value <= 1e11:
                    raise ValueError()
            except ValueError as error:
                raise Problem(400, "时间筛选无效") from error
        fields[name] = value
    return fields


class Handler(BaseHTTPRequestHandler):
    server_version = "NERO-Resource/2"
    sys_version = ""

    def setup(self):
        self.request.settimeout(12)
        super().setup()

    def log_message(self, fmt, *args):
        pass

    @property
    def console(self):
        return self.server.console

    def headers_for(self, status, content_type, length=None, attachment=None):
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        if length is not None:
            self.send_header("Content-Length", str(length))
        if attachment:
            self.send_header("Content-Disposition", f'attachment; filename="{attachment}"')
        self.send_header("Cache-Control", "no-store")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Content-Security-Policy",
                         "default-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'none'; style-src 'self'")
        self.end_headers()

    def send_bytes(self, status, data, content_type):
        self.headers_for(status, content_type, len(data))
        self.wfile.write(data)

    def json(self, status, data):
        self.send_bytes(status, json.dumps(data, ensure_ascii=False, allow_nan=False).encode(), "application/json")

    def check_host(self):
        host = self.headers.get("Host", "")
        if not HOST_PATTERN.fullmatch(host):
            raise Problem(403, "请通过本机 SSH 转发访问管理台")
        return host

    def require_session(self):
        auth = self.headers.get("Authorization", "")
        session = self.console.session(auth[7:]) if auth.startswith("Bearer ") else None
        if session is None:
            raise Problem(401, "请先通过 SSH 获取登录链接")
        return session

    def audit_csv(self, selected):
        self.headers_for(200, "text/csv; charset=utf-8", attachment="nero-audit.csv")
        for number, batch in enumerate(audit.batches(self.console.db, selected)):
            data = audit.export_csv(batch)
            self.wfile.write(data.split(b"\r\n", 1)[1] if number else data)

    def do_GET(self):
        try:
            self.check_host()
            url = urlsplit(self.path)
            if url.path in STATIC:
                filename, content_type = STATIC[url.path]
                self.send_bytes(200, (ROOT / "ui" / filename).read_bytes(), content_type)
                return
            session = self.require_session()
            query = parse_qs(url.query, max_num_fields=20)
            if url.path == "/api/state":
                self.json(200, self.console.inventory(session))
                return
            if url.path == "/api/audit":
                try:
                    page = int(query.get("page", ["1"])[0])
                    if not 1 <= page <= 10000000:
                        raise ValueError()
                except ValueError as error:
                    raise Problem(400, "页码无效") from error
                count, entries = audit.query(self.console.db, filters(query), (page - 1) * 30)
                self.json(200, {"total": count, "page": page, "size": 30, "entries": entries})
                return
            if url.path.startswith("/api/audit/"):
                identifier = url.path.removeprefix("/api/audit/")
                if len(identifier) > 70:
                    raise Problem(400, "审计编号无效")
                entry = audit.detail(self.console.db, identifier)
                if not entry:
                    raise Problem(404, "未找到审计记录")
                self.json(200, entry)
                return
            if url.path == "/api/export":
                self.audit_csv(filters(query))
                return
            raise Problem(404, "页面不存在")
        except Problem as error:
            self.json(error.status, {"error": str(error)})
        except (BrokenPipeError, ConnectionResetError):
            pass
        except (OSError, sqlite3.Error, ValueError) as error:
            print(f"读取失败：{type(error).__name__}: {error}", flush=True)
            self.json(503, {"error": "工作站暂时无法读取数据"})

    def do_POST(self):
        try:
            host = self.check_host()
            if self.headers.get("Origin") != f"http://{host}":
                raise Problem(403, "请求来源无效")
            if self.headers.get_content_type() != "application/json":
                raise Problem(415, "请求格式无效")
            try:
                length = int(self.headers.get("Content-Length", "0"))
                if not 0 < length <= 8192:
                    raise ValueError()
                payload = json.loads(self.rfile.read(length))
                if not isinstance(payload, dict):
                    raise ValueError()
            except (ValueError, UnicodeError) as error:
                raise Problem(400, "请求内容无效") from error
            if self.path == "/api/login":
                token, session = self.console.login(payload.get("ticket"))
                self.json(200, {"actor": session[0], "token": token})
                return
            session = self.require_session()
            if self.path == "/api/register":
                result = self.console.register(session[0], payload)
            elif self.path in {"/api/plan", "/api/plan-service", "/api/execute"}:
                result = self.console.privileged(self.path.rsplit("/", 1)[-1], session, payload)
            else:
                raise Problem(404, "操作不存在")
            self.json(200, result)
        except Problem as error:
            self.json(error.status, {"error": str(error)})
        except (BrokenPipeError, ConnectionResetError):
            pass
        except (OSError, sqlite3.Error) as error:
            print(f"写入失败：{type(error).__name__}: {error}", flush=True)
            self.json(503, {"error": "工作站读取或写入失败，请查看后台日志"})


def run(args):
    if monitor.UID == 0:
        raise SystemExit("请用普通 Linux 账号启动网页，特权代理独立运行")
    state = args.state.expanduser().resolve()
    state.mkdir(mode=0o700, parents=True, exist_ok=True)
    if state.stat().st_uid != monitor.UID or stat.S_IMODE(state.stat().st_mode) != 0o700:
        raise SystemExit(f"状态目录必须由当前用户持有且权限为 700：{state}")
    directory = socket_directory(monitor.UID)
    directory.mkdir(mode=0o755, exist_ok=True)
    check_login_directory(directory, monitor.UID)
    directory.chmod(0o755)
    with (directory / "instance.lock").open("a") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise SystemExit("该账号已有一份管理台正在运行")
        login_temp = directory / "login.py.new"
        login_temp.unlink(missing_ok=True)
        login_temp.write_bytes((ROOT / "login.py").read_bytes())
        login_temp.chmod(0o644)
        login_temp.replace(directory / "login.py")
        with ThreadingHTTPServer(("127.0.0.1", args.port), Handler) as http:
            http.console = Console(state, args.node, local_control=args.local_control)
            threading.Thread(target=http.console.collect, daemon=True).start()
            login_socket = directory / "login.sock"
            login_socket.unlink(missing_ok=True)
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as listener:
                listener.bind(str(login_socket))
                login_socket.chmod(0o666)
                listener.listen(16)
                threading.Thread(target=serve_login, args=(listener, http.console), daemon=True).start()
                print(f"{args.node} 管理台 http://127.0.0.1:{http.server_port} · 执行账号 {monitor.username(monitor.UID)}", flush=True)
                try:
                    http.serve_forever()
                except KeyboardInterrupt:
                    pass
                finally:
                    login_socket.unlink(missing_ok=True)


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser()
    commands = parser.add_subparsers(dest="command", required=True)
    server = commands.add_parser("serve")
    server.add_argument("--port", type=int, default=8790)
    server.add_argument("--node", default="113")
    server.add_argument("--state", type=Path, default=Path.home() / ".local/state/nero-resource")
    server.add_argument("--local-control", action="store_true",
                        help="allow the signed-in Linux service account to stop only its own tasks")
    args = parser.parse_args()
    if not 0 <= args.port <= 65535:
        parser.error("端口需要在 0–65535 之间")
    run(args)


if __name__ == "__main__":
    main()
