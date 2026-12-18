"""Nonoverlapping task display groups and resource aggregation."""
from collections import defaultdict

HOST_PROGRAMS = {"systemd", "sshd", "tmux", "tmux: server", "screen", "bash", "sh", "dash",
                 "zsh", "fish", "login", "sudo", "su", "nohup", "tini", "systemd-run"}


def children_index(rows):
    lookup = defaultdict(list)
    for row in rows:
        lookup[row.get("ppid")].append(row)
    return lookup


def descendants(root, children):
    seen = set()
    todo = [root]
    while todo:
        row = todo.pop()
        if row["pid"] in seen:
            continue
        seen.add(row["pid"])
        yield row
        todo.extend(reversed(children.get(row["pid"], ())))


def total(values):
    values = list(values)
    return sum(values) if values and all(value is not None for value in values) else None


def summary(rows):
    cards = defaultdict(list)
    for row in rows:
        for allocation in row.get("gpu") or []:
            cards[allocation["uuid"]].append(allocation["used"])
    listener_sets = [row.get("client_ids") for row in rows]
    clients = set().union(*(set(item) for item in listener_sets if item is not None))
    return {
        "count": len(rows),
        "cpu": total(row.get("cpu") for row in rows),
        "rss": total(row.get("rss") for row in rows),
        "disk_rate": total(row.get("read_rate") for row in rows),
        "write_rate": total(row.get("write_rate") for row in rows),
        "gpu": ([{"uuid": key, "used": total(values)} for key, values in sorted(cards.items())]
                if all(row.get("gpu") is not None for row in rows) else None),
        "ports": sorted({port for row in rows for port in row.get("ports") or []}),
        "network_complete": all(row.get("ports") is not None for row in rows),
        "clients": len(clients) if all(item is not None for item in listener_sets) else None,
        "tcp": total(row.get("tcp") for row in rows),
    }


def group_tasks(rows):
    ordinary = {row["pid"]: row for row in rows if row.get("system") is False}
    children = defaultdict(list)
    roots = []
    for row in ordinary.values():
        parent = ordinary.get(row.get("ppid"))
        if (parent and parent["uid"] == row["uid"] and parent["ticks"] <= row["ticks"]
                and parent.get("pgid") == row.get("pgid") and parent.get("cgroup") == row.get("cgroup")
                and parent.get("comm") not in HOST_PROGRAMS and parent.get("sid") == row.get("sid")):
            children[parent["pid"]].append(row)
        else:
            roots.append(row)
    tasks = []
    assigned = set()
    for root in roots + list(ordinary.values()):
        if root["pid"] in assigned:
            continue
        members = [row for row in descendants(root, children) if row["pid"] not in assigned]
        assigned.update(row["pid"] for row in members)
        classified = next((row for row in members if row.get("kind", "未分类") != "未分类"), root)
        services = [{**service, "id": row["id"], "pid": row["pid"]}
                    for row in members for service in row.get("services", ())]
        primary = services[0] if len(services) == 1 else None
        origins = {tuple(sorted(row["ai_origin"].items())): row["ai_origin"]
                   for row in members if row.get("ai_origin")}
        tasks.append({
            **summary(members), "id": root["id"], "pid": root["pid"], "uid": root["uid"],
            "user": root["user"], "started": root["started"],
            "kind": classified.get("kind", "未分类"), "basis": classified.get("basis", "用途未知"),
            "name": primary["name"] if primary else (classified.get("source") or classified["comm"]).rsplit("/", 1)[-1],
            "services": services,
            "ai_origins": list(origins.values()),
            "pids": [row["pid"] for row in members], "protected_candidate": root["comm"] in HOST_PROGRAMS
            or any(row.get("is_console") for row in members),
            "search": " ".join(str(value) for row in members for value in
                               (row["pid"], row.get("cwd"), row.get("exe"), row.get("command")) if value is not None),
        })
    return tasks
