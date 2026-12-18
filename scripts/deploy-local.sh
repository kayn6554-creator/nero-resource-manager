#!/usr/bin/env bash
set -euo pipefail
umask 077

if [ "$(id -u)" -eq 0 ]; then
  printf '%s\n' '请以平时运行管理台的普通 Linux 账号执行。' >&2
  exit 2
fi

root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)
cd "$root"
export NERO_RESOURCE_PYTHON=${NERO_RESOURCE_PYTHON:-python3}
"$NERO_RESOURCE_PYTHON" -I -c 'import os,signal,sys; assert sys.version_info >= (3,9), sys.version; fd=os.pidfd_open(os.getpid()); signal.pidfd_send_signal(fd,0); os.close(fd); print("pidfd OK")'

session=nero-resource-113
old_session=false
if tmux has-session -t "=$session" 2>/dev/null; then
  panes=$(tmux list-panes -s -t "=$session" -F '#{pane_pid} #{pane_current_path}')
  if [[ "$panes" == *$'\n'* ]]; then
    printf '%s\n' '该会话包含多个窗格，请先核对现有管理台。' >&2
    exit 2
  fi
  read -r pane_pid pane_path <<< "$panes"
  if [[ "$pane_path" != "$HOME/nero-resource-113" && "$pane_path" != "$root" ]]; then
    printf '请先核对会话目录：%s\n' "$pane_path" >&2
    exit 2
  fi
  "$NERO_RESOURCE_PYTHON" -I - "$pane_pid" <<'PY'
from pathlib import Path
import sys

argv = (Path("/proc") / str(int(sys.argv[1])) / "cmdline").read_bytes().split(b"\0")
if not any(Path(arg.decode(errors="replace")).name == "app.py" and next_arg == b"serve"
           for arg, next_arg in zip(argv, argv[1:])):
    raise SystemExit("现有窗格不是直接运行的管理台 app.py serve，请先核对")
PY
  old_session=true
elif [ -n "$(ss -H -ltn '( sport = :8790 )')" ]; then
  printf '%s\n' '8790 已有监听，请先核对其所属进程。' >&2
  exit 2
fi

state="$HOME/.local/state/nero-resource"
backups="$HOME/nero-resource-backups"
mkdir -p -m 700 "$state" "$backups"
if [ "$(stat -c '%u %a' "$state")" != "$(id -u) 700" ]; then
  printf '状态目录必须由当前用户持有，权限为 700：%s\n' "$state" >&2
  exit 2
fi
if [ -f "$state/console.sqlite3" ]; then
  stamp=$(date +%Y%m%d-%H%M%S)
  "$NERO_RESOURCE_PYTHON" scripts/backup.py "$state/console.sqlite3" "$backups/web-before-local-$stamp.sqlite3"
fi
"$NERO_RESOURCE_PYTHON" scripts/migrate.py "$state/console.sqlite3" --node 113

if "$old_session"; then
  tmux kill-session -t "=$session"
  for (( attempt=0; attempt<20; attempt++ )); do
    if [ -z "$(ss -H -ltn '( sport = :8790 )')" ]; then break; fi
    sleep 0.2
  done
fi
if [ -n "$(ss -H -ltn '( sport = :8790 )')" ]; then
  printf '%s\n' '旧管理台会话已结束，但 8790 仍有监听，请先确认其归属。' >&2
  exit 2
fi
bash scripts/start-web.sh --local-control
if ! curl --noproxy '*' --retry 4 --retry-connrefused -fsS \
    -o /dev/null -w '管理台 HTTP %{http_code}\n' http://127.0.0.1:8790/; then
  tail -n 35 console.log >&2 || true
  exit 1
fi
