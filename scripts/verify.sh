#!/usr/bin/env bash
set -euo pipefail

root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)
console_python=${NERO_RESOURCE_PYTHON:-python3}
cd "$root"
"$console_python" -m unittest discover -s tests -v
if command -v node >/dev/null; then
  if node -e 'const value = ({})?.value ?? 0;' >/dev/null 2>&1; then
    node --check ui/app.js
    node --check ui/rack.js
  else
    printf '%s\n' '跳过可选 JavaScript 语法检查，当前 Node.js 不支持前端使用的语法。'
  fi
fi
