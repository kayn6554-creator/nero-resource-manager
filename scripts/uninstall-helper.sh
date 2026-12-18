#!/usr/bin/env bash
set -euo pipefail
if [ "$(id -u)" -ne 0 ]; then
  printf '%s\n' "请使用 sudo 运行。代理审计与成员名单会保留。" >&2
  exit 2
fi
unit=/etc/systemd/system/nero-resource-helper.service
if [ -f "$unit" ]; then
  systemctl disable --now nero-resource-helper.service
  rm -f -- "$unit"
  systemctl daemon-reload
fi
for module in audit.py monitor.py process_tree.py task_classifier.py privileged_client.py backup.py helper/resource_helper.py; do
  rm -f -- "/usr/local/lib/nero-resource-helper/$module"
done
printf '%s\n' "代理已卸载。保留 /var/lib/nero-resource-helper 和 /etc/nero-resource-helper。"
