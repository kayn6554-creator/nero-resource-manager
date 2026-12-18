#!/usr/bin/env bash
set -euo pipefail

if (( $# > 1 )) || [[ ${1:-} != "" && ${1:-} != "--local-control" ]]; then
  printf '%s\n' '用法：bash scripts/start-web.sh [--local-control]' >&2
  exit 2
fi
local_control=${1:-}
root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)
console_python=${NERO_RESOURCE_PYTHON:-python3}
console_python=$(command -v "$console_python")
if [ "$(id -u)" -eq 0 ]; then
  printf '%s\n' "请使用普通 Linux 账号运行网页。" >&2
  exit 2
fi
"$console_python" -c 'import sys; assert sys.version_info >= (3,9), sys.version'
case "$console_python" in
  /*) ;;
  *) console_python=$(realpath -- "$console_python") ;;
esac
if [[ "$console_python" == *"'"* ]]; then
  printf '%s\n' "Python 路径不可含单引号。" >&2
  exit 2
fi
session=nero-resource-113
if tmux has-session -t "=$session" 2>/dev/null; then
  printf '%s\n' "管理台会话已存在：$session" >&2
  exit 2
fi
tmux new-session -d -s "$session" -c "$root" \
  "exec '$console_python' -u app.py serve --node 113 --port 8790 $local_control >> console.log 2>&1"
