#!/usr/bin/env python3
"""Run an AI-launched background workload in its own recorded Linux session."""
import argparse
import os
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import ai_origin
import monitor
from task_classifier import AI_TOOLS


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--agent", choices=AI_TOOLS, required=True)
    parser.add_argument("--label", required=True)
    parser.add_argument("--state", type=Path, default=Path.home() / ".local/state/nero-resource")
    parser.add_argument("--register-child", action="store_true", help=argparse.SUPPRESS)
    parser.add_argument("command", nargs=argparse.REMAINDER)
    options = parser.parse_args()
    command = options.command[1:] if options.command[:1] == ["--"] else options.command
    if os.geteuid() == 0 or not command or not ai_origin.valid_label(options.label):
        parser.error("请用普通账号指定 1–100 字符的标签，并提供 -- 后的实际命令")
    try:
        directory = ai_origin.marker_dir(options.state, create=True)
        if options.register_child:
            row = monitor.process(os.getpid(), detail=False)
            if row is None:
                raise ValueError("无法核对登记进程的身份")
            ai_origin.write_marker(directory, row, options.agent, options.label)
            print(f"已登记 {AI_TOOLS[options.agent]} · PID {row['pid']} · {options.label}", flush=True)
            os.execvp(command[0], command)
        launcher = [sys.executable, str(Path(__file__).resolve()), "--register-child",
                    "--agent", options.agent, "--label", options.label, "--state", str(options.state), "--", *command]
        process = subprocess.Popen(launcher, start_new_session=True)
        result = process.wait()
        return result if result >= 0 else 128 - result
    except KeyboardInterrupt:
        print("登记包装器退出；请在管理台确认任务状态。", file=sys.stderr)
        return 130
    except (OSError, ValueError) as error:
        print(f"AI 任务启动失败：{error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
