"""Classify from launch evidence and expose only a conservative launch summary."""
import re
from pathlib import PurePosixPath

SAFE_PATH = re.compile(r"/(?:[A-Za-z0-9_. @+-]+/)*[A-Za-z0-9_. @+-]*")
NS = re.compile(r"[A-Za-z0-9_.+-]{1,100}")
SECRET = re.compile(r"pass(word|wd)?|secret|token|api[-_]?key|credential|bearer|\.env(?:$|\.)|id_rsa|id_ed25519", re.I)
MATCHES = [
    ("训练", re.compile(r"torchrun|torch\.distributed\.run|deepspeed(?:\.launch)?|(?:[\w.-]+[._-])?train(?:er|[._-][\w.-]+)?\.py")),
    ("推理", re.compile(r"serve_(?:ee_sb|fast|openpi_policy)[\w.-]*\.py|vllm(?:\.entrypoints[.\w]*)?|tritonserver")),
    ("数据处理", re.compile(r"(?:preprocess|prepare|convert|dataset)[\w.-]*\.py")),
    ("Notebook", re.compile(r"jupyter(?:[-_][\w.-]+)?|ipykernel_launcher")),
    ("Web", re.compile(r"flask|uvicorn|gunicorn|hypercorn")),
    ("编译", re.compile(r"(?:[\w.-]+-)?(?:gcc|g\+\+|clang(?:\+\+)?|cc1plus|nvcc|ninja|cmake)(?:-[\d.]+)?")),
]
PYTHON = re.compile(r"python(?:[\d.]+)?")
AI_INTERPRETER = re.compile(r"(?:node|nodejs|python|python3)(?:[\d.]+)?")
AI_TOOLS = {
    "codex": "Codex", "claude": "Claude Code", "gemini": "Gemini CLI",
    "opencode": "OpenCode", "aider": "Aider",
}
AI_JS_PATHS = {
    "/@openai/codex/bin/codex.js": "codex",
    "/@anthropic-ai/claude-code/cli.js": "claude",
    "/@google/gemini-cli/dist/index.js": "gemini",
}


def ai_entry(args, exe):
    if not exe or not args:
        return None
    binary = PurePosixPath(exe).name.lower()
    if binary in AI_TOOLS:
        return binary
    if not AI_INTERPRETER.fullmatch(binary):
        return None
    if PYTHON.fullmatch(binary):
        entry, _, module = python_target(args)
        if entry and ((module and entry in {"aider", "aider.main"}) or
                      (not module and PurePosixPath(entry).name == "aider")):
            return "aider"
        return None
    for arg in args[1:]:
        if arg in {"-e", "-p", "--eval", "--print"} or arg.startswith(("--eval=", "--print=")):
            return None
        if arg.startswith("-"):
            continue
        normalized = "/" + arg.lstrip("/")
        for suffix, tool in AI_JS_PATHS.items():
            if normalized.endswith(suffix):
                return tool
        return None
    return None
NERO_ENTRY = re.compile(r"serve_(?:ee_sb|fast|openpi_policy)[A-Za-z0-9_.-]*\.py")
NERO_PORTS = {
    6713: "M5 Step Flag",
    6714: "M5 Phase 1",
    6715: "M5 Phase 2",
    6716: "Piper EE-SB 18000 原版",
    6717: "M5-P21-Prefix",
    6718: "Piper EE-SB 18000 IK 候选",
    6719: "Piper EE-SB 18000 FAST",
}


def clean_path(value):
    if value is None:
        return None
    if len(value) > 480 or SECRET.search(value) or not SAFE_PATH.fullmatch(value):
        return "[路径已隐去]"
    if any(len(part) >= 30 and re.fullmatch(r"[\w-]+", part)
           and re.search(r"[A-Za-z]", part) and re.search(r"\d", part)
           for part in value.split("/")):
        return "[路径已隐去]"
    return value


def safe_word(value):
    return value if NS.fullmatch(value) and not SECRET.search(value) else "[已隐去]"


def python_target(args):
    """Return the Python entry point and its own argv, without executing it."""
    index = 1
    while index < len(args):
        arg = args[index]
        if arg == "-c":
            break
        if arg in {"-m", "--"}:
            index += 1
            return args[index] if index < len(args) else None, args[index + 1:], arg == "-m"
        if arg in {"-W", "-X"}:
            index += 2
            continue
        if not arg.startswith("-"):
            return arg, args[index + 1:], False
        index += 1
    return None, [], False


def nero_launch(args, exe):
    if not args or not exe or not PYTHON.fullmatch(PurePosixPath(exe).name):
        return None
    target, parameters, module = python_target(args)
    entry = PurePosixPath(target).name if target else ""
    if module or not NERO_ENTRY.fullmatch(entry):
        return None
    flags = ("--port", "--model", "--model-dir", "--checkpoint", "--checkpoint-path", "--ckpt")
    values = {}
    for index, parameter in enumerate(parameters):
        if parameter == "--":
            break
        key, eq, value = parameter.partition("=")
        if key not in flags:
            continue
        if not eq:
            value = parameters[index + 1] if index + 1 < len(parameters) else ""
            if value.startswith("-"):
                value = ""
        values[key] = value if key not in values else ""
    port_value = values.get("--port", "")
    port = int(port_value) if re.fullmatch(r"[0-9]{1,5}", port_value) else None
    port = port if port and port <= 65535 else None

    def safe_path(flag):
        value = values.get(flag, "")
        if not value:
            return None
        normalized = clean_path(value if value.startswith("/") else "/" + value)
        return value if normalized and not normalized.startswith("[") else None

    model = safe_path("--model-dir") or safe_path("--model")
    weight = safe_path("--checkpoint") or safe_path("--checkpoint-path") or safe_path("--ckpt")
    parts = {part.lower() for flag in (model, weight) if flag for part in PurePosixPath(flag).parts}
    name = None
    if parts & {"m5-stepflag", "m5-step-flag"} and not entry.startswith("serve_ee_sb"):
        name = NERO_PORTS[6713]
    elif "m5-posttrain-phase1" in parts and not entry.startswith("serve_ee_sb"):
        name = NERO_PORTS[6714]
    elif "m5-posttrain-phase2" in parts and not entry.startswith("serve_ee_sb"):
        name = NERO_PORTS[6715]
    elif any(part.startswith("m5-phase21-prefix") for part in parts) and not entry.startswith("serve_ee_sb"):
        name = NERO_PORTS[6717]
    elif entry.startswith("serve_ee_sb") and parts & {"nero-piper-ee-sb-step18000", "epoch2-step18000.ckpt"}:
        name = {
            "serve_ee_sb.py": NERO_PORTS[6716],
            "serve_ee_sb_ik_candidate.py": NERO_PORTS[6718],
            "serve_ee_sb_fast.py": NERO_PORTS[6719],
        }.get(entry, "Piper EE-SB 18000")
    return {"entry": entry, "arg_port": port, "model": model, "checkpoint": weight, "name": name}


def nero_listeners(launch_info, ports):
    if launch_info is None or not ports:
        return []
    result = []
    for port in ports:
        matched = launch_info["arg_port"] == port
        verified = launch_info["name"] if matched else None
        preset = NERO_PORTS.get(port)
        result.append({
            **launch_info, "port": port, "name": verified or preset or launch_info["entry"],
            "verified": bool(verified), "preset": preset,
            "single_close": matched and len(ports) == 1,
        })
    return result


def launch(args, exe, comm):
    if not args:
        return None, "未分类", "命令行不可读取", None
    exe_name = PurePosixPath(exe or args[0]).name
    launch_path = exe or args[0]
    safe_exe = clean_path(launch_path) if launch_path.startswith("/") else safe_word(launch_path)
    target = None
    module = False
    if PYTHON.fullmatch(exe_name) or PYTHON.fullmatch(PurePosixPath(args[0]).name):
        entry, _, module = python_target(args)
        if entry and (module or entry.endswith(".py") or any(pattern.fullmatch(PurePosixPath(entry).name)
                                                            for _, pattern in MATCHES)):
            target = entry
    token = PurePosixPath(target).name if target else exe_name
    command = safe_exe
    visible_target = None
    if target:
        # Only normal module names and source paths are displayed; all app arguments are omitted.
        candidate = clean_path(target) if target.startswith("/") else clean_path("/" + target)
        visible_target = candidate if not candidate or target.startswith("/") or candidate.startswith("[") else candidate[1:]
        if module:
            visible_target = safe_word(target)
        command += (" -m " if module else " ") + visible_target
    if len(args) > 1 or target:
        command += " …"
    for kind, pattern in MATCHES:
        if pattern.fullmatch(token):
            return command, kind, f"启动入口 {safe_word(token)}", visible_target
    basis = "Python 程序，用途未知" if PYTHON.fullmatch(exe_name) else "未匹配已知启动入口"
    return command, "未分类", basis, visible_target
