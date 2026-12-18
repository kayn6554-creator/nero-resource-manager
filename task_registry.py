"""Live task registration and advisory idle classification."""
import json
import time

import audit
from privileged_client import Problem
from task_classifier import AI_TOOLS

MANUAL_AGENTS = {**AI_TOOLS, "other": "其他 AI"}


def manual_origin(record):
    agent = record.get("ai_agent") if record else None
    if agent not in MANUAL_AGENTS:
        return None
    return {"agent": agent, "tool": MANUAL_AGENTS[agent], "source": "manual",
            "label": f"登记人 {record['ai_confirmed_by']}" if record.get("ai_confirmed_by") else None,
            "detached": False}


def load(db_path):
    try:
        with audit.transaction(db_path) as db:
            current = {row["id"]: {"id": row["id"], **json.loads(row["metadata"]),
                       "registered_by": row["registered_by"], "updated_by": row["updated_by"]}
                       for row in db.execute("SELECT * FROM registry_v2")}
            legacy = {}
            if db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='jobs'").fetchone():
                legacy = {row["id"]: dict(row) for row in db.execute("SELECT * FROM jobs")}
            return current, legacy
    except (OSError, ValueError) as error:
        raise Problem(503, "任务登记读取失败") from error


def record_for(task, records, legacy):
    if task["id"] in records:
        return records[task["id"]]
    old = legacy.get(task["id"].rsplit(".", 1)[0])
    if old and old["port"] in task["ports"]:
        return {"id": task["id"], "name": old["name"], "deadline": old["deadline"],
                "project": "", "purpose": "", "owner": "", "note": "",
                "registered_by": old["owner"], "updated_by": old["owner"], "legacy": True}
    return None


def text_value(payload, key, maximum, required=False):
    value = payload.get(key, "")
    if not isinstance(value, str) or len(value) > maximum or any(ord(char) < 32 for char in value):
        raise Problem(400, f"字段格式错误：{key}")
    if required and not value.strip():
        raise Problem(400, f"需要填写：{key}")
    return value.strip()


def register(db_path, node, task, actor, payload):
    metadata = {key: text_value(payload, key, maximum, required=(key == "name"))
                for key, maximum in (("name", 100), ("project", 100), ("purpose", 360),
                                     ("owner", 100), ("note", 500))}
    minutes = payload.get("minutes")
    if minutes is not None and (type(minutes) is not int or not 1 <= minutes <= 43200):
        raise Problem(400, "预计运行时长需要 1–43200 分钟")
    metadata["deadline"] = time.time() + minutes * 60 if minutes else None
    previous = task.get("record")
    prior = previous or {}
    agent = payload.get("ai_agent", prior.get("ai_agent", ""))
    if not isinstance(agent, str) or (agent and agent not in MANUAL_AGENTS):
        raise Problem(400, "请选择有效的人工补记来源")
    metadata["ai_agent"] = agent
    metadata["ai_confirmed_by"] = (
        (prior.get("ai_confirmed_by") if agent == prior.get("ai_agent") else actor) if agent else None
    )
    now = time.time()
    with audit.transaction(db_path) as db:
        db.execute("""INSERT INTO registry_v2 (id, metadata, registered_by, updated_by, updated_at)
                      VALUES (?, ?, ?, ?, ?)
                      ON CONFLICT(id) DO UPDATE SET metadata=excluded.metadata,
                      updated_by=excluded.updated_by, updated_at=excluded.updated_at""",
                   (task["id"], json.dumps(metadata, ensure_ascii=False),
                    previous["registered_by"] if previous else actor, actor, now))
        audit.add_event(db, audit.event(node, actor, task["user"], metadata["name"],
                                        "登记修改" if previous else "任务登记",
                                        identity=task["id"], pid=task["pid"], before=previous, after=metadata))
    return metadata


class Activity:
    def __init__(self):
        self.idle_since = {}
        self.last_sample = None
        self.result = {}

    def update(self, tasks, sample, now):
        if sample["timestamp"] == self.last_sample:
            return self.result
        gap = self.last_sample is None or sample["timestamp"] - self.last_sample > 18
        self.last_sample = sample["timestamp"]
        busy_cards = {gpu["uuid"]: gpu["load"] for gpu in sample["gpus"]} if sample["gpu_ok"] else {}
        continuing = {}
        status = {}
        for task in tasks:
            cpu, read, write = task["cpu"], task["disk_rate"], task["write_rate"]
            clients, tcp = task["clients"], task["tcp"]
            rates = (cpu, read, write, clients, tcp)
            gpu = task["gpu"]
            gpu_loads = [busy_cards.get(card["uuid"]) for card in (gpu or [])]
            if all(value is not None for value in rates):
                disk = read + write
                if cpu >= 5 or disk >= 65536 or clients or tcp:
                    status[task["id"]] = ("活跃", "近期 CPU、磁盘或 TCP 有活动")
                    continue
                low_gpu = (gpu is not None and all(value is not None and value < 5 for value in gpu_loads))
                confirmed_low = low_gpu and task["kind"] not in {"推理", "Notebook", "Web"}
                start = now if gap else self.idle_since.get(task["id"], now)
                if confirmed_low:
                    continuing[task["id"]] = start
                if confirmed_low and now - start >= 600 and now - task["started"] >= 900:
                    status[task["id"]] = ("疑似闲置",
                                          "连续至少 10 分钟 CPU <5%、磁盘 <64 KiB/s、无已建立 TCP，相关整卡负载 <5%")
                else:
                    status[task["id"]] = ("低活动", "CPU、磁盘和 TCP 近期活动低，按用途和数据完整度持续观察")
            else:
                status[task["id"]] = ("待采集", "活动指标尚不完整")
        self.idle_since = continuing
        self.result = status
        return status
