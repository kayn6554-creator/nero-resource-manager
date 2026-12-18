"""Correlate AI provenance without treating it as a permission or signal target."""
import json
import os
import re
import stat
import tempfile
from collections import defaultdict
from pathlib import Path

from task_classifier import AI_TOOLS

MAX_RECORDS = 600
MARKER_RE = re.compile(r"[a-f0-9-]{36}\.\d{1,10}\.\d{1,22}\.\d{1,10}\.json")


def valid_label(text):
    return (isinstance(text, str) and 1 <= len(text) <= 100 and
            not any(ord(char) < 32 or ord(char) == 127 for char in text))


def marker_dir(state, *, create=False):
    path = state / "ai-launches"
    if create:
        state.mkdir(mode=0o700, parents=True, exist_ok=True)
        path.mkdir(mode=0o700, exist_ok=True)
    for folder in (state, path):
        info = folder.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o700:
            raise ValueError(f"登记目录需由当前用户持有，权限为 700：{folder}")
    return path


def write_marker(directory, row, agent, label):
    filename = row["id"] + ".json"
    if agent not in AI_TOOLS or not valid_label(label) or not MARKER_RE.fullmatch(filename):
        raise ValueError("来源登记格式错误")
    if row["uid"] != os.geteuid() or row["pid"] != row["sid"] or row["pid"] != row["pgid"]:
        raise ValueError("来源登记需要当前账号独立的 Linux 会话")
    fd, temp_name = tempfile.mkstemp(prefix=".new-", dir=directory)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            json.dump({"agent": agent, "label": label}, stream, ensure_ascii=False)
        os.replace(temp_name, directory / filename)
    finally:
        Path(temp_name).unlink(missing_ok=True)


def recent_markers(state, boot_id, rows):
    active_sessions = {row.get("sid") for row in rows if row.get("uid") == os.geteuid()}
    try:
        directory = marker_dir(state)
        filenames = sorted((file.name for file in directory.iterdir()
                            if file.name.startswith(boot_id + ".") and MARKER_RE.fullmatch(file.name)
                            and int(file.name.split(".")[1]) in active_sessions),
                           key=lambda name: int(name.split(".")[2]), reverse=True)[:MAX_RECORDS]
    except (OSError, ValueError):
        return []
    result = []
    for filename in filenames:
        _, root_pid, start, uid, _ = filename.split(".")
        if int(uid) != os.geteuid():
            continue
        try:
            flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
            with os.fdopen(os.open(directory / filename, flags), "rb") as stream:
                info = os.fstat(stream.fileno())
                if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077:
                    continue
                payload = json.loads(stream.read(2048))
            if not isinstance(payload, dict) or payload.get("agent") not in AI_TOOLS or not valid_label(payload.get("label")):
                continue
        except (OSError, ValueError, TypeError):
            continue
        result.append({"agent": payload["agent"], "label": payload["label"], "pid": int(root_pid), "start": int(start),
                       "uid": int(uid), "id": filename[:-5]})
    return result


def origin(agent, source, pid, label=None, *, detached=False):
    return {"agent": agent, "tool": AI_TOOLS[agent], "source": source,
            "pid": pid, "label": label, "detached": detached}


def annotate(rows, markers, previous):
    indexed = {row["pid"]: row for row in rows}
    sessions = defaultdict(list)
    signals = {}
    for row in rows:
        if row.get("system") is False:
            sessions[(row["uid"], row.get("sid"))].append(row)
        agent = row.get("ai_tool")
        if agent in AI_TOOLS and row.get("uid") is not None:
            signals[row["pid"]] = origin(agent, "agent", row["pid"])
    for record in markers:
        anchor = indexed.get(record["pid"])
        if anchor and anchor["id"] != record["id"]:
            continue
        detached = not anchor or anchor.get("state") in {"Z", "X", "x"}
        for row in sessions.get((record["uid"], record["pid"]), ()):
            if row.get("ticks", -1) >= record["start"]:
                signals.setdefault(row["pid"], origin(record["agent"], "registered", record["pid"],
                                                      record["label"], detached=detached))

    results = dict(signals)
    for row in rows:
        path = []
        seen = set()
        current = row
        while current and current["pid"] not in results and current["pid"] not in seen:
            seen.add(current["pid"])
            path.append(current)
            parent = indexed.get(current.get("ppid"))
            if (not parent or current.get("uid") is None or parent.get("uid") != current["uid"]
                    or parent.get("ticks", -1) > current.get("ticks", -1)):
                current = None
            else:
                current = parent
        evidence = results.get(current["pid"]) if current else None
        for child in reversed(path):
            if evidence and evidence["source"] in {"agent", "registered", "ancestry"}:
                evidence = {**evidence, "source": "ancestry"}
            else:
                historical = previous.get(child["id"])
                evidence = {**historical, "source": "observed", "detached": True} if historical else None
            results[child["pid"]] = evidence

    return [{**row, "ai_origin": results.get(row["pid"])} for row in rows]
