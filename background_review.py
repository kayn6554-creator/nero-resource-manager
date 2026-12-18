"""Read-only hints for triaging old background workloads with unknown provenance."""
import subprocess
from collections import defaultdict

MIN_AGE_SECONDS = 30 * 60
MIN_RAM_BYTES = 128 * 1024**2
EXITED = {"Z", "X", "x"}
PANE_FORMAT = "#{pane_pid}\t#{session_attached}\t#{pane_dead}\t#{session_name}\t#{window_index}.#{pane_index}"


def tmux_panes():
    """Inspect the ordinary service account's default tmux server."""
    try:
        result = subprocess.run(["tmux", "list-panes", "-a", "-F", PANE_FORMAT],
                                capture_output=True, text=True, timeout=1, check=True)
    except (OSError, subprocess.SubprocessError, UnicodeError):
        return {}
    panes = defaultdict(set)
    for line in result.stdout.splitlines():
        fields = line.split("\t")
        if len(fields) != 5:
            continue
        pid, attached, dead, name, pane = fields
        if not pid.isdecimal() or not attached.isdecimal() or dead != "0":
            continue
        if not name or len(name) > 100 or not all(char.isprintable() for char in name):
            continue
        label = f"{name}:{pane}" if all(part.isdecimal() for part in pane.split(".")) else name
        panes[int(pid)].add((label, int(attached) > 0))
    return panes


def describe(rows, tasks, panes, owner_uid, timestamp):
    index = {row["pid"]: row for row in rows}
    descriptions = {}
    for task in tasks:
        root = index[task["pid"]]
        if root.get("state") in EXITED or task.get("protected_candidate"):
            continue
        matched = set()
        if root.get("uid") == owner_uid:
            cursor = root
            seen = set()
            while cursor and cursor["pid"] not in seen:
                pid = cursor["pid"]
                seen.add(pid)
                matched.update(panes.get(pid, ()))
                parent = index.get(cursor.get("ppid"))
                if not parent or parent.get("uid") != owner_uid or parent.get("ticks", 0) > cursor["ticks"]:
                    break
                cursor = parent
        evidence = []
        if root.get("ppid") == 1:
            evidence.append("当前父进程为 PID 1")
        sid = root.get("sid")
        leader = index.get(sid)
        if sid and sid != root["pid"] and (not leader or leader.get("state") in EXITED):
            evidence.append(f"采样中无存活的会话首进程（SID {sid}）")
        if matched and not any(attached for _, attached in matched):
            evidence.append("所在 tmux 会话无已连接客户端")
        resource = []
        if any(gpu.get("used") for gpu in task.get("gpu") or []):
            resource.append("仍占用 GPU 显存")
        if (task.get("rss") or 0) >= MIN_RAM_BYTES:
            resource.append("RSS 至少 128 MiB")
        if task.get("ports"):
            resource.append("仍监听端口 " + ", ".join(map(str, task["ports"])))
        old_enough = timestamp - task["started"] >= MIN_AGE_SECONDS
        descriptions[task["id"]] = {
            "background_reasons": ["已运行至少 30 分钟", *evidence, *resource]
            if old_enough and evidence and resource else [],
            "tmux": [{"target": label, "attached": attached} for label, attached in sorted(matched)],
        }
    return descriptions


def review_reasons(task, info, phase, record, now):
    if task.get("protected_candidate") or phase == "停止中":
        return []
    reasons = {
        "异常残留": ["操作审计记录的残留进程仍存在"],
        "超出预计时间": ["已超出任务登记的预计结束时间"],
    }.get(phase, [])
    if any(origin.get("detached") for origin in task.get("ai_origins", ())):
        reasons.append("已记录的 AI 启动链或会话首进程消失")
    deadline = record.get("deadline") if record else None
    if deadline is None or deadline <= now:
        reasons.extend(info.get("background_reasons", ()))
    return reasons
