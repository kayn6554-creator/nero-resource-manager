"""Linux procfs sampling and local NVIDIA GPU inventory."""
import csv
import hashlib
import io
import os
import pwd
import re
import subprocess
import threading
import time
from collections import defaultdict
from functools import lru_cache
from pathlib import Path

from task_classifier import SECRET, ai_entry, clean_path, launch, nero_launch, nero_listeners

PROC = Path("/proc")
BOOT_ID = (PROC / "sys/kernel/random/boot_id").read_text().strip()
TICKS = os.sysconf("SC_CLK_TCK")
PAGE = os.sysconf("SC_PAGE_SIZE")
UID = os.geteuid()
BOOT_TIME = next(int(line.split()[1]) for line in (PROC / "stat").read_text().splitlines()
                 if line.startswith("btime "))


@lru_cache(maxsize=512)
def username(uid):
    try:
        return pwd.getpwuid(uid).pw_name
    except KeyError:
        return str(uid)


def uid_bounds():
    values = {}
    try:
        for line in Path("/etc/login.defs").read_text().splitlines():
            fields = line.split("#", 1)[0].split()
            if len(fields) == 2 and fields[0] in {"UID_MIN", "UID_MAX"}:
                values[fields[0]] = int(fields[1])
    except (OSError, ValueError):
        pass
    return max(1, values.get("UID_MIN", 1000)), min(65533, values.get("UID_MAX", 60000))


UID_MIN, UID_MAX = uid_bounds()


def ordinary(uid):
    return uid is not None and UID_MIN <= uid <= UID_MAX


def read_text(path):
    try:
        return path.read_text(errors="replace")
    except OSError:
        return None


def read_link(path):
    try:
        return os.readlink(path)
    except OSError:
        return None


def stat_fields(path):
    return (path / "stat").read_text().rsplit(")", 1)[1].split()


def values(text):
    return dict(line.split(":", 1) for line in (text or "").splitlines() if ":" in line)


def kib(fields, name):
    try:
        return int(fields[name].split()[0]) * 1024
    except (KeyError, ValueError, IndexError):
        return None


def process(pid, detail=True):
    path = PROC / str(pid)
    try:
        st = stat_fields(path)
    except FileNotFoundError:
        return None
    except (OSError, ValueError, IndexError):
        return {"pid": pid, "id": f"unreadable.{pid}", "access": "unreadable",
                "uid": None, "euid": None, "user": None, "comm": "不可读取"}
    status = values(read_text(path / "status"))
    uid_values = status.get("Uid", "").split()
    try:
        uid, euid = map(int, uid_values[:2])
    except ValueError:
        uid = euid = None
    cgroup = read_text(path / "cgroup")
    v2 = next((line[3:] for line in (cgroup or "").splitlines() if line.startswith("0::")), None)
    unit_path = v2 or next((line.split(":", 2)[2] for line in (cgroup or "").splitlines()
                            if ":name=systemd:" in line), None)
    ticks = int(st[19])
    comm = (read_text(path / "comm") or status.get("Name", "")).strip()
    if not re.fullmatch(r"[A-Za-z0-9_.+:/@ -]{1,80}", comm) or SECRET.search(comm):
        comm = "[名称已隐去]"
    exe = read_link(path / "exe")
    try:
        exe_stat = (path / "exe").stat()
        exe_fingerprint = (exe_stat.st_dev, exe_stat.st_ino, exe_stat.st_ctime_ns)
    except OSError:
        exe_fingerprint = None
    raw_args = b""
    try:
        with (path / "cmdline").open("rb") as stream:
            limit = 65536 if detail else 4096
            raw_args = stream.read(limit + 1)
            args = raw_args.decode(errors="replace").rstrip("\x00").split("\x00") if len(raw_args) <= limit else []
        args = args if args and args[0] else []
    except OSError:
        args = []
    nero = nero_launch(args, exe)
    own_entry = any("/nero-resource-" in arg and Path(arg).name in {"app.py", "login.py"}
                    for arg in args[:4]) or (
        any(Path(arg).name == "app.py" for arg in args[:4]) and "serve" in args[1:5]
        and "nero-resource" in (read_link(path / "cwd") or ""))
    info = {
        "id": f"{BOOT_ID}.{pid}.{ticks}.{uid}", "pid": pid, "ticks": ticks,
        "uid": uid, "euid": euid, "user": username(uid) if uid is not None else None,
        "ppid": int(st[1]), "pgid": int(st[2]), "sid": int(st[3]), "state": st[0],
        "started": BOOT_TIME + ticks / TICKS,
        "comm": comm, "exe": clean_path(exe), "exe_name": Path(exe).name if exe else None,
        "privileged": len(uid_values) != 4 or len(set(uid_values)) != 1
            or any(int(status.get(field, "0").strip(), 16) for field in ("CapEff", "CapPrm", "CapAmb")),
        "cgroup": clean_path(unit_path), "cg_raw": cgroup, "unit_path": unit_path,
        "access": "partial" if uid is None or exe is None or cgroup is None else "ok",
        "exe_fingerprint": exe_fingerprint, "own_entry": own_entry, "nero_launch": nero,
        "nero_fingerprint": hashlib.sha256(raw_args).hexdigest() if nero else None,
        "system": not ordinary(uid) if uid is not None else None,
        "cpu_ticks": int(st[11]) + int(st[12]), "rss": kib(status, "VmRSS"),
        "vsz": kib(status, "VmSize"),
    }
    if info["rss"] is None and uid is not None and exe:
        info["rss"] = max(0, int(st[21])) * PAGE
    if detail:
        command, kind, basis, source = launch(args, exe, comm)
        disk = values(read_text(path / "io"))
        info.update(command=command, kind=kind, basis=basis, source=source,
                    ai_tool=ai_entry(args, exe),
                    cwd=clean_path(read_link(path / "cwd")),
                    read_bytes=int(disk["read_bytes"]) if "read_bytes" in disk else None,
                    write_bytes=int(disk["write_bytes"]) if "write_bytes" in disk else None)
    try:
        if int(stat_fields(path)[19]) != ticks or values(read_text(path / "status")).get("Uid", "").split() != uid_values:
            return None
    except (OSError, ValueError, IndexError):
        return None
    return info


def pids():
    return [int(path.name) for path in PROC.iterdir() if path.name.isdigit()]


def sockets():
    entries = {}
    listening = set()
    valid = True
    for filename in ("tcp", "tcp6"):
        try:
            lines = (PROC / "net" / filename).read_text().splitlines()[1:]
        except FileNotFoundError:
            valid = valid and filename != "tcp"
            continue
        except OSError:
            valid = False
            continue
        for line in lines:
            fields = line.split()
            if len(fields) < 10 or fields[3] not in {"0A", "01"}:
                continue
            port = int(fields[1].rsplit(":", 1)[1], 16)
            if fields[3] == "0A":
                listening.add(port)
            if fields[9] != "0":
                entries[fields[9]] = (port, fields[3])
    return entries, listening, valid


def process_sockets(pid, entries):
    listeners = {}
    clients = {}
    try:
        fds = list((PROC / str(pid) / "fd").iterdir())
    except OSError:
        return None, None, None, None
    namespace = read_link(PROC / str(pid) / "ns/net")
    if namespace is None or namespace != read_link(PROC / "self/ns/net"):
        return None, None, None, None
    for fd in fds:
        target = read_link(fd)
        if target and target.startswith("socket:["):
            inode = target[8:-1]
            details = entries.get(inode)
            if details is None:
                continue
            port, state = details
            (listeners if state == "0A" else clients)[inode] = port
    ports = set(listeners.values())
    return sorted(ports), len(clients), list(listeners), clients


def nvidia_query(kind, fields):
    result = subprocess.run(
        ["nvidia-smi", f"--query-{kind}={','.join(fields)}", "--format=csv,noheader,nounits"],
        capture_output=True, text=True, timeout=3, check=True,
    )
    rows = [[value.strip() for value in row] for row in csv.reader(io.StringIO(result.stdout))]
    if any(len(row) != len(fields) for row in rows):
        raise ValueError("unexpected nvidia-smi output")
    return rows


def number(value):
    try:
        return int(value)
    except ValueError:
        return None


def gpu_inventory():
    gpus = []
    allocations = defaultdict(list)
    gpu_ok = apps_ok = False
    try:
        for index, uuid, name, used, total, load, temp in nvidia_query(
            "gpu", ["index", "uuid", "name", "memory.used", "memory.total", "utilization.gpu", "temperature.gpu"]
        ):
            gpus.append(dict(index=int(index), uuid=uuid, name=name, used=number(used),
                             total=number(total), load=number(load), temp=number(temp)))
        gpu_ok = bool(gpus)
    except (OSError, subprocess.SubprocessError, ValueError):
        gpus = []
    try:
        for uuid, pid, used in nvidia_query("compute-apps", ["gpu_uuid", "pid", "used_gpu_memory"]):
            allocations[int(pid)].append({"uuid": uuid, "used": number(used)})
        apps_ok = True
    except (OSError, subprocess.SubprocessError, ValueError):
        allocations.clear()
    return gpus, allocations, gpu_ok, apps_ok



def host_counters():
    fields = [int(value) for value in (read_text(PROC / "stat") or "").splitlines()[0].split()[1:9]]
    return sum(fields), sum(fields[3:5])


def physical_memory():
    fields = values(read_text(PROC / "meminfo"))
    total = kib(fields, "MemTotal")
    available = kib(fields, "MemAvailable")
    return total, total - available if total is not None and available is not None else None


def rate(current, previous, seconds):
    if current is None or previous is None or seconds <= 0 or current < previous:
        return None
    return (current - previous) / seconds


class GPUProbe:
    def __init__(self):
        self.latest = ([], {}, False, False)
        threading.Thread(target=self.poll, daemon=True).start()

    def poll(self):
        while True:
            self.latest = gpu_inventory()
            time.sleep(4)


class Sampler:
    def __init__(self):
        self.previous = {}
        self.host_previous = None
        self.gpu_previous = None

    def collect(self, gpu_sample=None):
        timestamp = time.time()
        clock = time.monotonic()
        gpus, allocations, gpu_ok, apps_ok = gpu_inventory() if gpu_sample is None else gpu_sample
        if not gpu_ok and self.gpu_previous:
            gpus, gpu_timestamp = self.gpu_previous
        else:
            gpu_timestamp = timestamp if gpu_ok else None
            if gpu_ok:
                self.gpu_previous = (gpus, timestamp)
        entries, _, network_ok = sockets()
        total, used = physical_memory()
        system_cpu = None
        sys_total, sys_idle = host_counters()
        if self.host_previous:
            old_total, old_idle = self.host_previous
            if sys_total > old_total:
                system_cpu = min(100, max(0, 100 * (1 - (sys_idle - old_idle) / (sys_total - old_total))))
        self.host_previous = sys_total, sys_idle
        sample = {}
        processes = []
        for pid in sorted(set(pids()) | set(allocations)):
            info = process(pid)
            if info is None:
                if pid not in allocations:
                    continue
                info = {"pid": pid, "id": f"unreadable.{pid}", "access": "unreadable",
                        "user": None, "uid": None, "euid": None, "comm": "不可读取或已退出"}
            ports, tcp, listeners, connections = process_sockets(pid, entries) if network_ok else (None,) * 4
            if info.get("ticks") is not None:
                try:
                    if int(stat_fields(PROC / str(pid))[19]) != info["ticks"]:
                        continue
                except (OSError, ValueError, IndexError):
                    continue
            old = self.previous.get(info["id"], {})
            seconds = clock - old.get("clock", clock)
            cpu = rate(info.get("cpu_ticks"), old.get("cpu_ticks"), seconds)
            rss = info.get("rss")
            info.update(
                ports=ports, tcp=tcp, listener_ids=listeners,
                services=nero_listeners(info.get("nero_launch"), ports),
                is_console=bool(info.get("own_entry")),
                client_ids=([inode for inode, port in connections.items() if port in (ports or [])]
                            if connections is not None else None),
                cpu=None if cpu is None else cpu * 100 / TICKS,
                ram_pct=100 * rss / total if rss is not None and total else None,
                read_rate=rate(info.get("read_bytes"), old.get("read_bytes"), seconds),
                write_rate=rate(info.get("write_bytes"), old.get("write_bytes"), seconds),
                gpu=allocations.get(pid, []) if apps_ok else None,
            )
            sample[info["id"]] = {"clock": clock, **{key: info.get(key)
                                      for key in ("cpu_ticks", "read_bytes", "write_bytes")}}
            for raw in ("cg_raw", "unit_path", "exe_name", "privileged", "exe_fingerprint", "own_entry",
                        "nero_launch", "nero_fingerprint"):
                info.pop(raw, None)
            processes.append(info)
        self.previous = sample
        return {"timestamp": timestamp, "gpus": sorted(gpus, key=lambda gpu: gpu["index"]),
                "gpu_timestamp": gpu_timestamp, "gpu_ok": gpu_ok, "apps_ok": apps_ok,
                "sockets_ok": network_ok, "processes": processes,
                "host_cpu": system_cpu, "ram_total": total, "ram_used": used}
