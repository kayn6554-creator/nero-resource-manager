"""Durable audit events and additive migration of the original SQLite database."""
import csv
import io
import json
import sqlite3
import time
import uuid
from contextlib import contextmanager


@contextmanager
def transaction(path):
    db = sqlite3.connect(path, timeout=10)
    db.row_factory = sqlite3.Row
    db.execute("PRAGMA synchronous=FULL")
    try:
        with db:
            yield db
    finally:
        db.close()


def migrate(path, node="113"):
    with transaction(path) as db:
        db.execute("PRAGMA journal_mode=WAL")
        db.executescript("""
            CREATE TABLE IF NOT EXISTS registry_v2 (
                id TEXT PRIMARY KEY, metadata TEXT NOT NULL, registered_by TEXT NOT NULL,
                updated_by TEXT NOT NULL, updated_at REAL NOT NULL
            );
            CREATE TABLE IF NOT EXISTS audit_events (
                seq INTEGER PRIMARY KEY, id TEXT UNIQUE NOT NULL, at REAL NOT NULL, node TEXT NOT NULL,
                actor TEXT NOT NULL, owner TEXT NOT NULL, task TEXT NOT NULL, action TEXT NOT NULL,
                data TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS audit_at ON audit_events(at DESC, seq DESC);
            CREATE INDEX IF NOT EXISTS audit_actor ON audit_events(actor, at DESC);
            CREATE INDEX IF NOT EXISTS audit_owner ON audit_events(owner, at DESC);
            CREATE TABLE IF NOT EXISTS sync_cursor (
                source TEXT PRIMARY KEY, seq INTEGER NOT NULL
            );
        """)
        if db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='history'").fetchone():
            for row in db.execute("SELECT * FROM history ORDER BY id"):
                add_event(db, event(node, row["actor"], "", row["target"], row["action"],
                                    at=row["at"], event_id=f"legacy:{row['id']}", result=row["detail"]))


def event(node, actor, owner, task, action, *, at=None, event_id=None, **data):
    return {"id": event_id or uuid.uuid4().hex, "at": at if at is not None else time.time(),
            "node": node, "actor": actor, "owner": owner, "task": task, "action": action, "data": data}


def add_event(db, item):
    db.execute("""INSERT OR IGNORE INTO audit_events (id, at, node, actor, owner, task, action, data)
                  VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
               (*[item[key] for key in ("id", "at", "node", "actor", "owner", "task", "action")],
                json.dumps(item["data"], ensure_ascii=False, allow_nan=False)))


def unpack(row):
    return {**dict(row), "data": json.loads(row["data"])}


def reconcile_interruptions(path):
    """An interrupted broker can report uncertainty, but can never replay a signal."""
    with transaction(path) as db:
        requests = {}
        finished = set()
        for row in db.execute("""SELECT * FROM audit_events
            WHERE action IN ('关闭请求','强制关闭请求','关闭结果','关闭超时／发现残留','关闭失败')"""):
            item = unpack(row)
            request = item["data"].get("request_id")
            if not request:
                continue
            if item["action"] in {"关闭请求", "强制关闭请求"}:
                requests[request] = item
            else:
                finished.add(request)
        for request in requests.keys() - finished:
            old = requests[request]
            data = {**old["data"], "result": "代理中断，关闭结果未知，需复核；没有重放信号"}
            add_event(db, event(old["node"], old["actor"], old["owner"], old["task"], "关闭失败", **data))


def changes(path, cursor, limit=40):
    with transaction(path) as db:
        return [unpack(row) for row in db.execute(
            "SELECT * FROM audit_events WHERE seq > ? ORDER BY seq LIMIT ?", (cursor, limit))]


def selection(filters):
    clauses, params = [], []
    for key in ("actor", "owner", "action"):
        value = filters.get(key)
        if value:
            clauses.append(f"{key}=?")
            params.append(value)
    if filters.get("task"):
        clauses.append("instr(lower(task), lower(?)) > 0")
        params.append(filters["task"])
    for name, operator in (("from", ">="), ("to", "<=")):
        if name in filters:
            clauses.append(f"at {operator} ?")
            params.append(filters[name])
    return (" WHERE " + " AND ".join(clauses) if clauses else ""), params


def query(path, filters, offset=0, limit=30, include_data=False):
    where, params = selection(filters)
    with transaction(path) as db:
        count = db.execute("SELECT count(*) FROM audit_events" + where, params).fetchone()[0]
        cols = "*" if include_data else "id, at, node, actor, owner, task, action"
        rows = db.execute(f"SELECT {cols} FROM audit_events" + where +
                          " ORDER BY at DESC, seq DESC LIMIT ? OFFSET ?", [*params, limit, offset])
        return count, [(unpack(row) if include_data else dict(row)) for row in rows]


def batches(path, filters):
    where, params = selection(filters)
    with transaction(path) as db:
        cursor = db.execute("SELECT * FROM audit_events" + where + " ORDER BY at DESC, seq DESC", params)
        batch = cursor.fetchmany(128)
        while batch:
            yield [unpack(row) for row in batch]
            batch = cursor.fetchmany(128)
        yield []


def detail(path, identifier):
    with transaction(path) as db:
        row = db.execute("SELECT * FROM audit_events WHERE id=?", (identifier,)).fetchone()
        return unpack(row) if row else None


def export_csv(rows):
    def cell(value):
        value = "" if value is None else str(value)
        return "'" + value if value.lstrip().startswith(("=", "+", "-", "@")) or value.startswith(("\t", "\r", "\n")) else value

    result = io.StringIO(newline="")
    output = csv.writer(result)
    output.writerow(["时间 Unix 秒", "节点", "操作人", "真实所属账号", "任务", "类型", "进程标识", "PID",
                     "原因", "确认对象", "确认方式", "声明时间 Unix 秒", "信号", "结果", "证据 JSON"])
    for entry in rows:
        data = entry["data"]
        output.writerow([cell(value) for value in (
            entry["at"], entry["node"], entry["actor"], entry["owner"], entry["task"], entry["action"],
            data.get("identity"), data.get("pid"), data.get("reason"), data.get("confirmed_with"),
            data.get("method"), data.get("confirmed_at"), data.get("signal"), data.get("result"),
            json.dumps(data, ensure_ascii=False))])
    return result.getvalue().encode("utf-8-sig")
