"""Fixed, bounded Unix socket protocol used only between trusted local components."""
import json
import socket
import stat
import struct
from pathlib import Path

DIRECTORY = Path("/run/nero-resource-helper")
CONTROL = DIRECTORY / "control.sock"
AUTH = DIRECTORY / "auth.sock"
MAX_REQUEST = 32768
MAX_RESPONSE = 64 * 1024 * 1024


class Problem(Exception):
    def __init__(self, status, message):
        super().__init__(message)
        self.status = status


def peer(conn):
    return struct.unpack("3i", conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))


def read_line(conn, limit):
    with conn.makefile("rb") as stream:
        data = stream.readline(limit + 1)
    if not data.endswith(b"\n") or len(data) > limit:
        raise ValueError("invalid message frame")
    packet = json.loads(data)
    if not isinstance(packet, dict):
        raise ValueError("message must be an object")
    return packet


def send(conn, packet):
    conn.sendall(json.dumps(packet, ensure_ascii=False, allow_nan=False).encode() + b"\n")


def protected_socket(path):
    folder = path.parent.lstat()
    target = path.lstat()
    return stat.S_ISDIR(folder.st_mode) and folder.st_uid == 0 and not folder.st_mode & 0o022 \
        and stat.S_ISSOCK(target.st_mode) and target.st_uid == 0


def call(op, payload=None, timeout=5):
    try:
        if not protected_socket(CONTROL):
            raise OSError("invalid helper socket")
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as conn:
            conn.settimeout(timeout)
            conn.connect(str(CONTROL))
            if peer(conn)[1] != 0:
                raise OSError("invalid helper identity")
            send(conn, {"op": op, **(payload or {})})
            response = read_line(conn, MAX_RESPONSE)
    except (OSError, ValueError, UnicodeError) as error:
        raise Problem(503, "特权代理未响应或权限不可用") from error
    if "error" in response:
        raise Problem(response.get("status", 503), response["error"])
    return response
