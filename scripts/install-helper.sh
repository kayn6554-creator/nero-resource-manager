#!/usr/bin/env bash
set -euo pipefail

if [ "$(id -u)" -ne 0 ] || [ "$#" -lt 1 ] || [ "$#" -gt 2 ]; then
  printf '%s\n' "用法：sudo bash scripts/install-helper.sh <后台Linux账号> [/usr/bin/python3.11]" >&2
  exit 2
fi
source_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)
web_uid=$(id -u "$1")
web_gid=$(id -g "$1")
python_path=$(realpath -e -- "${2:-/usr/bin/python3}")
if [ "$web_uid" -eq 0 ] || [ "$web_gid" -eq 0 ] || [[ "$python_path" != /usr/bin/python3* ]] ||
   [[ "$python_path" =~ [^a-zA-Z0-9._/-] ]]; then
  printf '%s\n' "请使用普通后台账号及 /usr/bin 下由系统管理员维护的 Python。" >&2
  exit 2
fi
for path in "$python_path" /usr/bin /usr /; do
  read -r owner permissions < <(stat -Lc '%u %a' -- "$path")
  if [ "$owner" -ne 0 ] || (( (8#$permissions & 0022) != 0 )); then
    printf 'Python 安装路径可由非 root 写入：%s\n' "$path" >&2
    exit 2
  fi
done
"$python_path" -I -c 'import os,signal,sys; assert sys.version_info >= (3,9); fd=os.pidfd_open(os.getpid()); signal.pidfd_send_signal(fd,0); os.close(fd); print("pidfd OK")'
install -d -o root -g root -m 0755 /usr/local/lib/nero-resource-helper/helper
install -d -o root -g root -m 0755 /etc/nero-resource-helper
for module in audit.py monitor.py process_tree.py task_classifier.py privileged_client.py; do
  install -o root -g root -m 0644 "$source_dir/$module" /usr/local/lib/nero-resource-helper/
done
install -o root -g root -m 0644 "$source_dir/helper/resource_helper.py" /usr/local/lib/nero-resource-helper/helper/
install -o root -g root -m 0644 "$source_dir/scripts/backup.py" /usr/local/lib/nero-resource-helper/backup.py
if [ ! -e /etc/nero-resource-helper/members.txt ]; then
  install -o root -g root -m 0600 /dev/null /etc/nero-resource-helper/members.txt
fi
unit_temp=$(mktemp)
trap 'rm -f -- "$unit_temp"' EXIT
sed -e "s|@PYTHON@|$python_path|g" -e "s|@WEB_UID@|$web_uid|g" -e "s|@WEB_GID@|$web_gid|g" \
  "$source_dir/helper/systemd/nero-resource-helper.service" > "$unit_temp"
install -o root -g root -m 0644 "$unit_temp" /etc/systemd/system/nero-resource-helper.service
systemctl daemon-reload
systemctl restart nero-resource-helper.service
systemctl is-active --quiet nero-resource-helper.service
systemctl enable nero-resource-helper.service
printf '%s\n' "特权代理已启动。sudo journalctl -u nero-resource-helper.service -n 40 --no-pager"
