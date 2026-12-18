#!/usr/bin/env python3
"""Issue a one-time browser URL for the calling Linux account."""
import argparse
import json
import os
import socket
import stat
import struct
import time
from pathlib import Path


def socket_directory(uid):
    return Path("/tmp") / f"nero-resource-{uid}"


def check_login_directory(path, uid):
    info = path.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != uid or info.st_mode & 0o022:
        raise RuntimeError(f"登录目录所有者或权限异常：{path}")


def request_grant():
    path = Path("/run/nero-resource-helper/auth.sock")
    try:
        directory = path.parent.lstat()
        info = path.lstat()
        if (not stat.S_ISDIR(directory.st_mode) or directory.st_uid != 0 or directory.st_mode & 0o022
                or not stat.S_ISSOCK(info.st_mode) or info.st_uid != 0):
            return None
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as conn:
            conn.settimeout(3)
            conn.connect(str(path))
            _, uid, _ = struct.unpack("3i", conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
            if uid != 0:
                return None
            conn.sendall(b'{"op":"issue"}\n')
            with conn.makefile(encoding="utf-8") as stream:
                result = json.loads(stream.readline(2048))
            return result.get("grant")
    except (OSError, ValueError):
        return None


def login(args):
    import pwd

    grant = request_grant()
    try:
        uid = pwd.getpwnam(args.server_user).pw_uid if args.server_user else monitor.UID
        directory = socket_directory(uid)
        check_login_directory(directory, uid)
        login_socket = directory / "login.sock"
        info = login_socket.lstat()
        if not stat.S_ISSOCK(info.st_mode) or info.st_uid != uid:
            raise RuntimeError("登录套接字异常")
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
            client.settimeout(3)
            client.connect(str(login_socket))
            _, peer_uid, _ = struct.unpack("3i", client.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
            if peer_uid != uid:
                raise RuntimeError("登录套接字身份异常")
            client.sendall(json.dumps({"grant": grant}).encode() + b"\n")
            with client.makefile(encoding="utf-8") as stream:
                result = json.loads(stream.readline(4096))
    except (OSError, RuntimeError, ValueError, KeyError) as error:
        raise SystemExit(f"无法连接管理台登录入口：{error}")
    if "error" in result:
        raise SystemExit(result["error"])
    print(f"http://127.0.0.1:{args.local_port}/#login={result['ticket']}", flush=True)
    if args.hold:
        print("在本机浏览器打开上方链接。保持本终端运行，按 Ctrl+C 结束转发。", flush=True)
        try:
            while True:
                time.sleep(60)
        except KeyboardInterrupt:
            pass


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--server-user")
    parser.add_argument("--local-port", type=int, default=8790)
    parser.add_argument("--hold", action="store_true")
    args = parser.parse_args()
    if not 1 <= args.local_port <= 65535:
        parser.error("本地端口需要在 1–65535 之间")
    login(args)
