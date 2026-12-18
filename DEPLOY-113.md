# 113 部署与验收手册

把示例中的 `operator` 替换成运行管理台的 Linux 账号，把 `workstation.example.invalid` 替换成你的工作站地址或 SSH 别名。其他成员用自己的 SSH 账号连接。安装跨用户停止功能时，由工作站管理员在系统目录安装代理。

## 没有 sudo 权限时

下载安装新版 ZIP 后，通过个人 SSH 账号上传。从既有 V1 升级时，无需 sudo 的脚本会先校验 Python 和旧管理台会话，再备份原数据库并切换网页。部署前应等网页发起的停止操作结束。

```powershell
scp .\nero-resource-manager.zip operator@workstation.example.invalid:nero-resource-manager.zip
ssh operator@workstation.example.invalid
```

```bash
mkdir -p "$HOME/nero-resource-v2"
unzip -n "$HOME/nero-resource-manager.zip" -d "$HOME/nero-resource-v2"
cd "$HOME/nero-resource-v2/nero-resource-manager"
bash scripts/deploy-local.sh
```

脚本默认使用 `python3`。若 113 上的系统 Python 不支持 pidfd，在运行脚本前按第 2 节设置 `NERO_RESOURCE_PYTHON`，指向已通过检查的 Python。例如，可以选用现有的 XR-1 虚拟环境。脚本成功时显示 `管理台 HTTP 200`。用第 6 节的 SSH 命令重新获取登录链接。

已有 V2 在其他目录运行时，脚本会要求先核对现有 tmux 会话。按第 5 节确认旧会话的目录和启动命令，等候正在进行的停止操作结束，关闭旧管理台会话，再在新目录运行 `bash scripts/deploy-local.sh`。

本模式由 `operator` 的普通账号权限采集进程。其他用户受系统权限限制的字段可能显示未知。只有 `operator` 本人登录后可关闭 `operator` 名下且通过任务边界预检的进程。管理员将来安装特权代理后，使用默认的 `bash scripts/start-web.sh` 可以切回跨用户模式。两种模式都保留同一网页历史记录。

## 1. Windows 上传

下载 `nero-resource-manager.zip` 后，在文件所在目录打开 PowerShell。平时用 SSH 跳板机别名的同学可以沿用同一别名。

```powershell
scp .\nero-resource-manager.zip operator@workstation.example.invalid:nero-resource-manager.zip
ssh operator@workstation.example.invalid
```

## 2. 在 113 解包、备份与检查

```bash
mkdir -p "$HOME/nero-resource-v2"
unzip -n "$HOME/nero-resource-manager.zip" -d "$HOME/nero-resource-v2"
cd "$HOME/nero-resource-v2/nero-resource-manager"
uname -r
python3 --version
nvidia-smi -L
ss -ltn '( sport = :8790 )'
tmux ls
```

默认网页 Python 使用 `python3`。若需要使用其他解释器，把 `/path/to/venv/bin/python` 替换成工作站上现有的绝对路径，在 **网页账号终端** 检查版本和 pidfd。

```bash
export NERO_RESOURCE_PYTHON=/path/to/venv/bin/python
"$NERO_RESOURCE_PYTHON" --version
"$NERO_RESOURCE_PYTHON" -I -c 'import os, signal; fd = os.pidfd_open(os.getpid()); signal.pidfd_send_signal(fd, 0); os.close(fd); print("pidfd OK")'
```

运行自动化验证。进程测试创建隔离 CPU 测试进程。网页脚本由浏览器执行，113 上的 Node.js 仅用于可选语法检查。旧版 Node.js 会跳过该检查。

```bash
bash scripts/verify.sh
```

备份旧网页源码和现有数据库。若从未安装 V1，相应目录或数据库不存在时跳过那条备份。

```bash
backup_stamp=$(date +%Y%m%d-%H%M%S)
python_web=${NERO_RESOURCE_PYTHON:-python3}
mkdir -p -m 700 "$HOME/nero-resource-backups"
if [ -d "$HOME/nero-resource-113" ]; then
  tar -C "$HOME" -czf "$HOME/nero-resource-backups/v1-code-$backup_stamp.tar.gz" nero-resource-113
fi
if [ -f "$HOME/.local/state/nero-resource/console.sqlite3" ]; then
  "$python_web" scripts/backup.py "$HOME/.local/state/nero-resource/console.sqlite3" \
    "$HOME/nero-resource-backups/web-$backup_stamp.sqlite3"
fi
```

## 3. 拆分安装特权代理

请由 113 管理员审阅部署包后执行。代理 Python 必须来自系统管理的 `/usr/bin`，不可使用 `operator` 家目录里的虚拟环境。安装脚本会在写入系统文件前检查 pidfd。若当前 `/usr/bin/python3` 太旧，请管理员选择系统已有的合适解释器，例如真实存在的 `/usr/bin/python3.11`。

```bash
sudo bash scripts/install-helper.sh operator /usr/bin/python3
sudo systemctl status nero-resource-helper.service --no-pager
sudo journalctl -u nero-resource-helper.service -n 40 --no-pager
sudo ls -l /run/nero-resource-helper/
```

正常情况：systemd 服务为 active。目录由 root 所有，`auth.sock` 允许本机用户发起身份登记，代理通过内核凭据和名单判断。实际控制套接字 `control.sock` 是 root/网页账号主组的 0660 套接字，代理还强制校验对端 UID 等于指定网页账号。发信号还需要与该 SSH 会话绑定的代理凭证，浏览器只能调用预设接口。

代理代码安装到 `/usr/local/lib/nero-resource-helper`，审计保存在 `/var/lib/nero-resource-helper/audit.sqlite3`。如果暂时没有安装权限，可以先运行网页查看普通账号可读的资源，停止功能会明确标记为不可用。

## 4. 配置成员

`operator` 默认有权限。其他成员须在两份名单里各加一行，他们使用自己的 **113 Linux 用户名**和 SSH 凭据。

```bash
mkdir -p -m 700 "$HOME/.local/state/nero-resource"
chmod 700 "$HOME/.local/state/nero-resource"
nano "$HOME/.local/state/nero-resource/members.txt"
sudoedit /etc/nero-resource-helper/members.txt
```

网页名单属于 `operator`。特权名单必须由 root 所有、不可由组或其他人写入。管理员可用 `sudo stat -c '%U %a %n' /etc/nero-resource-helper/members.txt` 检查。成员添加后重新拿一次 SSH 链接即可获得新凭证。

## 5. 切换网页

若 8790 已在使用，先核对它确实属于旧管理台，再停止旧管理台会话。不要用这条命令处理其他 tmux 会话。若有停止操作正在进行，应先等它结束。

```bash
tmux list-panes -t '=nero-resource-113' -F '#{pane_current_path} #{pane_current_command}'
```

核对后切换：

```bash
if tmux has-session -t '=nero-resource-113' 2>/dev/null; then
  tmux kill-session -t '=nero-resource-113'
fi
python_web=${NERO_RESOURCE_PYTHON:-python3}
"$python_web" scripts/migrate.py "$HOME/.local/state/nero-resource/console.sqlite3" --node 113
bash scripts/start-web.sh
tail -n 30 console.log
curl --noproxy '*' -sS -o /dev/null -w 'HTTP %{http_code}\n' http://127.0.0.1:8790/
```

迁移增加表和索引，V1 的 `jobs` 和 `history` 保留。仍在运行且稳定标识与端口匹配的 V1 登记可在 V2 显示。已经退出的 V1 任务记录仍在数据库和历史记录里。

## 6. 登录网页

在自己的电脑上打开 PowerShell。在 Linux 或 macOS 终端也可使用同一条命令。

```powershell
ssh -o ExitOnForwardFailure=yes -L 127.0.0.1:8790:127.0.0.1:8790 operator@workstation.example.invalid 'python3 /tmp/nero-resource-$(id -u operator)/login.py --server-user operator --local-port 8790 --hold'
```

在 Windows CMD 中，使用双引号包住远程命令。

```cmd
ssh -o ExitOnForwardFailure=yes -L 127.0.0.1:8790:127.0.0.1:8790 operator@workstation.example.invalid "python3 /tmp/nero-resource-$(id -u operator)/login.py --server-user operator --local-port 8790 --hold"
```

`@` 前的账号是你自己的 SSH 登录账号。`id -u` 和 `--server-user` 后的 `operator` 填运行管理台的账号。输入 SSH 凭据后，打开终端打印的完整链接并保持 SSH 窗口运行。链接两分钟内有效，可使用一次。重启管理台或代理后，停止会话须重新登录。若本地 8790 已占用，改 `-L` 中第一个端口和 `--local-port` 为 8791，远程端口保持 8790。

## 7. 现场验证跨用户停止

首先在网页打开「全部进程」，按至少两个 Linux 账号筛选，查看无显卡进程、PPID、CPU、RAM 和已建立 TCP。等待第二个样本后再看 CPU。

请用 **另一个已授权的普通 Linux 账号**上传或运行包中的 `scripts/smoke-workload.py`。它只在本机监听临时端口，运行时间有限，无需 GPU。以下是在该测试账号的 113 终端执行的命令，其中路径应指向测试账号自己可读取的文件：

```bash
setsid python3 "$HOME/smoke-workload.py" --seconds 300 --ignore-term &
```

记录它打印的 `fixture root`、`child` 和 `port`。如果需要第二个应继续运行的对照任务，再独立运行一次同一条命令，保留两个不同根 PID。

1. 在自己的 SSH 账号网页搜索测试根 PID，对照真实所属是测试账号。打开「关闭…」，先执行 Dry Run。目标必须与 fixture 的两个 PID 一致。
2. 对这个测试任务完成线下许可说明和 PID 确认后执行 SIGTERM。退出结果应显示主进程和测试端口退出，故意忽略 SIGTERM 的子进程残留。对照任务保持运行。
3. 点击「复核残留并申请强制关闭」。核对只剩 fixture 子进程，重新填写原因，确认后查看 SIGKILL 结果。确认另一个对照任务继续运行。
4. 在「操作审计」按本次操作者和任务筛选，检查预检、请求、SIGTERM、残留、SIGKILL 与前后快照。导出 CSV。
5. 对实际训练或推理服务上线后先检查 Dry Run；进程组不明确的任务沿用其原有停止流程。

新任务可以由启动它的账号通过自己的 systemd 用户服务进入专用 cgroup。示例需在该用户的 systemd 用户管理器可用时执行：

```bash
systemd-run --user --unit=nero-task-smoke.service --collect --same-dir \
  /usr/bin/python3 "$HOME/smoke-workload.py" --seconds 300
```

## 8. 日常运维

```bash
cd "$HOME/nero-resource-v2/nero-resource-manager"
tail -n 80 console.log
sudo journalctl -u nero-resource-helper.service -n 80 --no-pager
tmux kill-session -t '=nero-resource-113'
bash scripts/start-web.sh
```

如果原来使用免 sudo 模式，重启时用 `bash scripts/start-web.sh --local-control`。若部署时设置了 `NERO_RESOURCE_PYTHON`，在当前终端重新设置后再执行启动命令。

单独停止或重启代理：

```bash
sudo systemctl stop nero-resource-helper.service
sudo systemctl restart nero-resource-helper.service
sudo systemctl status nero-resource-helper.service --no-pager
```

代理停机期间，网页以普通账号权限采集。停止网页或代理只影响管理功能，各模型进程由其原启动方式管理。

### 备份

使用 SQLite 在线备份命令，能包含已提交的 WAL。管理员备份代理库时，应在 root 专用目录保存。成员名单也应分别备份并保留原权限。

```bash
stamp=$(date +%Y%m%d-%H%M%S)
python_web=${NERO_RESOURCE_PYTHON:-python3}
"$python_web" scripts/backup.py "$HOME/.local/state/nero-resource/console.sqlite3" \
  "$HOME/nero-resource-backups/web-$stamp.sqlite3"
sudo install -d -m 700 /var/backups/nero-resource
sudo /usr/bin/python3 -I /usr/local/lib/nero-resource-helper/backup.py /var/lib/nero-resource-helper/audit.sqlite3 \
  "/var/backups/nero-resource/helper-$stamp.sqlite3"
```

后续更新请解包到新版本目录，先备份两个数据库，重新执行验证，再由管理员更新代理并切换网页目录。版本切换后重新获取一次性链接。

### 回滚与卸载

V1 源码仍在原目录或前面归档的备份里。对 V2 库先执行在线备份。关掉 V2 的网页和代理，再以 V1 目录启动旧版网页。由于 V2 迁移保留 V1 的表，V1 仍可读取原有记录。V2 新增的日志留在当前 SQLite 及代理审计库中，V1 界面仅显示它原先支持的数据。

```bash
tmux kill-session -t '=nero-resource-113'
sudo systemctl stop nero-resource-helper.service
cd "$HOME/nero-resource-113"
tmux new-session -d -s nero-resource-113 -c "$PWD" \
  'exec python3 -u app.py serve --node 113 --port 8790 >> console.log 2>&1'
```

如果计划长期卸载代理，从 V2 目录运行：

```bash
sudo bash scripts/uninstall-helper.sh
```

该命令停用且移除已安装的代理代码和 unit。root 审计、成员名单、网页数据库及源码备份仍保留。恢复旧数据库快照前，应先关闭网页并由管理员单独归档当前库及其 WAL/SHM，再在该状态路径恢复经过完整性验证的 sqlite 备份。通常回滚代码即可。
