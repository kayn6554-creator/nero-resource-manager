#!/usr/bin/env python3
"""Time-limited, CPU-only diagnostic process. Use only for deployment acceptance."""
import argparse
import os
import select
import signal
import socket
import time


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--seconds", type=int, default=300)
    parser.add_argument("--ignore-term", action="store_true", help="only the child ignores SIGTERM")
    args = parser.parse_args()
    if not 30 <= args.seconds <= 1800:
        parser.error("--seconds must be 30–1800")
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        child = os.fork()
        if child == 0:
            listener.close()
            if args.ignore_term:
                signal.signal(signal.SIGTERM, signal.SIG_IGN)
            print(f"fixture child={os.getpid()}", flush=True)
            time.sleep(args.seconds)
            return
        print(f"fixture root={os.getpid()} child={child} port={listener.getsockname()[1]}", flush=True)
        connections = []
        try:
            while not os.waitpid(child, os.WNOHANG)[0]:
                if select.select([listener], [], [], 0.25)[0]:
                    conn, _ = listener.accept()
                    if len(connections) >= 8:
                        connections.pop(0).close()
                    connections.append(conn)
        finally:
            for conn in connections:
                conn.close()


if __name__ == "__main__":
    main()
