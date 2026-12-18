"use strict";

const byId = id => document.getElementById(id);
const int = new Intl.NumberFormat("zh-CN", { maximumFractionDigits: 0 });
const dates = new Intl.DateTimeFormat("zh-CN", { dateStyle: "short", timeStyle: "medium" });
const PAGE_SIZE = 30;
const titles = { overview: "工作站总览", tasks: "任务管理", processes: "全部进程", audit: "操作审计" };
const ui = {
  state: null, view: "overview", token: sessionStorage.getItem("nero-resource-token"),
  page: { tasks: 1, processes: 1, audit: 1 }, loading: false, acting: false,
  auditRequest: 0, auditFilters: new URLSearchParams(), renderKey: {}, toast: null,
};

function el(tag, value = "", className = "") {
  const node = document.createElement(tag);
  node.textContent = value;
  node.className = className;
  return node;
}

function button(label, action, css = "light-button") {
  const control = el("button", label, css);
  control.type = "button";
  control.addEventListener("click", action);
  return control;
}

const fmtDate = value => value == null ? "未知" : dates.format(value * 1000);
const pct = value => value == null ? "未知" : `${value.toFixed(1)}%`;
const mib = value => value == null ? "未知" : `${int.format(value)} MiB`;
function bytes(value) {
  if (value == null) return "未知";
  if (value < 1024) return `${int.format(value)} B`;
  if (value < 1024 ** 2) return `${(value / 1024).toFixed(1)} KiB`;
  if (value < 1024 ** 3) return `${(value / 1024 ** 2).toFixed(1)} MiB`;
  return `${(value / 1024 ** 3).toFixed(1)} GiB`;
}
function duration(epoch) {
  if (epoch == null) return "未知";
  const minutes = Math.max(0, Math.floor((Date.now() / 1000 - epoch) / 60));
  const days = Math.floor(minutes / 1440);
  const hours = Math.floor(minutes / 60) % 24;
  return [days ? `${days} 天` : "", hours ? `${hours} 小时` : "", `${minutes % 60} 分`].filter(Boolean).join(" ");
}

async function fetchAPI(path, payload) {
  const options = { cache: "no-store", headers: {} };
  if (ui.token) options.headers.Authorization = `Bearer ${ui.token}`;
  if (payload !== undefined) {
    options.method = "POST";
    options.headers["Content-Type"] = "application/json";
    options.body = JSON.stringify(payload);
  }
  const response = await fetch(path, options);
  if (!response.ok) {
    const result = await response.json();
    throw Object.assign(new Error(result.error || "请求失败"), { status: response.status });
  }
  return response;
}
async function api(path, payload) {
  return (await fetchAPI(path, payload)).json();
}

function loggedOut(message) {
  byId("workspace").hidden = byId("actor").hidden = true;
  byId("login-panel").hidden = false;
  byId("connection").textContent = "未登录";
  byId("link-dot").classList.remove("online");
  if (message) byId("login-message").textContent = message;
  ui.state = null;
  ui.token = null;
  sessionStorage.removeItem("nero-resource-token");
  if (byId("dialog").open) byId("dialog").close();
}

function notice(message) {
  byId("warning").textContent = message;
  byId("warning").hidden = !message;
}

function toast(message) {
  const node = byId("toast");
  node.textContent = message;
  node.hidden = false;
  clearTimeout(ui.toast);
  ui.toast = setTimeout(() => { node.hidden = true; }, 6000);
}

async function refresh() {
  if (ui.loading) return;
  ui.loading = true;
  try {
    const state = await api("/api/state");
    ui.state = state;
    byId("actor").textContent = state.actor;
    byId("actor").hidden = byId("workspace").hidden = false;
    byId("login-panel").hidden = true;
    byId("connection").textContent = state.stale ? "数据过期" : "已连接";
    byId("link-dot").classList.toggle("online", !state.stale);
    byId("host-label").textContent = `NERO / NODE ${state.node}`;
    byId("rack-label").textContent = `NODE ${state.node}`;
    byId("updated").textContent = state.timestamp ? `采样于 ${fmtDate(state.timestamp)}` : "等待采样";
    const missing = [];
    if (state.waiting) missing.push("正在采集首个样本");
    if (!state.waiting) {
      if (state.stale) missing.push("当前保留上一次采集结果");
      if (state.stop_owner) missing.push(`无需 sudo 模式 · 仅 ${state.stop_owner} 本人可关闭该账号的任务 · 其他账号只读`);
      if (!state.helper_ready) missing.push("特权代理暂不可用，跨用户明细和停止功能受限");
      else if (!state.stop_supported) missing.push("当前后台无法使用 pidfd，停止功能不可用");
      else if (!state.stop_authorized) missing.push("当前登录没有特权凭证，从个人 SSH 账号重新进入后可核对");
      if (!state.gpu_ok) missing.push(state.gpu_timestamp ? `GPU 指标过期 · ${fmtDate(state.gpu_timestamp)}` : "GPU 指标未知");
      if (!state.apps_ok) missing.push("GPU 进程清单未知");
      if (!state.sockets_ok) missing.push("TCP 状态未知");
    }
    notice(missing.join(" · "));
    if (!state.waiting && !byId("dialog").open && ui.view !== "audit") render();
  } catch (error) {
    if (error.status === 401 || !ui.state) return loggedOut(error.message);
    byId("connection").textContent = "连接中断";
    byId("link-dot").classList.remove("online");
    notice("更新失败，当前保留上一次采集结果。");
  } finally {
    ui.loading = false;
  }
}

function setView(view) {
  ui.view = view;
  byId("page-title").textContent = titles[view];
  Object.keys(titles).forEach(item => { byId(`view-${item}`).hidden = item !== view; });
  document.querySelectorAll("nav [data-page]").forEach(control => {
    if (control.dataset.page === view) control.setAttribute("aria-current", "page");
    else control.removeAttribute("aria-current");
  });
  if (view === "audit") loadAudit();
  else if (ui.state && !ui.state.waiting) render();
}

function stateGPU(allocation) {
  const gpu = ui.state.gpus.find(card => card.uuid === allocation.uuid);
  return gpu ? `GPU ${gpu.index}` : allocation.uuid;
}
function gpuText(gpu) {
  if (gpu == null) return "未知";
  return gpu.length ? gpu.map(item => `${stateGPU(item)} · ${mib(item.used)}`).join(" / ") : "—";
}
function vram(row) {
  return row.gpu && row.gpu.every(allocation => allocation.used != null)
    ? row.gpu.reduce((sum, item) => sum + item.used, 0) : null;
}

function renderOverview() {
  const { gpus, jobs, processes, apps_ok } = ui.state;
  const occupied = apps_ok ? new Set(processes.flatMap(process => (process.gpu || []).map(item => item.uuid))) : null;
  const totalVram = gpus.length && gpus.every(card => card.total != null) ? gpus.reduce((sum, card) => sum + card.total, 0) : null;
  const usedVram = totalVram != null && gpus.every(card => card.used != null) ? gpus.reduce((sum, card) => sum + card.used, 0) : null;
  const active = jobs.filter(task => task.phase === "活跃").length;
  const idle = jobs.filter(task => task.phase === "疑似闲置").length;
  const users = new Set(processes.filter(process => process.system === false).map(process => process.uid)).size;
  const entries = [
    ["CPU", pct(ui.state.host_cpu), "整机采样利用率"],
    ["RAM", ui.state.ram_total ? pct(ui.state.ram_used == null ? null : ui.state.ram_used * 100 / ui.state.ram_total) : "未知",
      `${bytes(ui.state.ram_used)} / ${bytes(ui.state.ram_total)}`],
    ["GPU", gpus.length || "未知", occupied ? `${gpus.filter(card => occupied.has(card.uuid)).length} 张有计算进程` : "计算进程未知"],
    ["显存", totalVram == null ? "未知" : bytes(totalVram * 1024 ** 2), `已用 ${usedVram == null ? "未知" : bytes(usedVram * 1024 ** 2)}`],
    ["可见进程", int.format(processes.length), `${users} 个普通用户账号`],
    ["活跃任务", int.format(active), `${idle} 个疑似闲置`],
  ];
  const key = JSON.stringify([entries, gpus, [...(occupied || [])], apps_ok]);
  if (ui.renderKey.overview === key) return;
  ui.renderKey.overview = key;
  byId("host-metrics").replaceChildren(...entries.map(([label, value, caption]) => {
    const card = el("div", "", "panel metric");
    card.append(el("span", label), el("strong", value, "mono"), el("small", caption));
    return card;
  }));
  byId("gpu-summary").textContent = gpus.length ? "整卡利用率、显存和温度" : "等待 NVIDIA 指标";
  const choose = uuid => {
    populate("task-gpu", ui.state.gpus.map(card => [card.uuid, `GPU ${card.index}`]), "所有显卡");
    byId("task-gpu").value = uuid;
    ui.page.tasks = 1;
    setView("tasks");
  };
  byId("gpu-list").replaceChildren(...gpus.map(gpu => {
    const card = button("", () => choose(gpu.uuid), "gpu");
    const top = el("span", "", "gpu-top");
    top.append(el("span", `GPU ${gpu.index}`), el("span", gpu.temp == null ? "未知" : `${gpu.temp} °C`));
    const meter = document.createElement("meter");
    meter.max = gpu.total || 1;
    meter.value = gpu.used || 0;
    meter.hidden = gpu.total == null || gpu.used == null;
    meter.setAttribute("aria-label", `GPU ${gpu.index} 显存`);
    card.append(top, el("span", gpu.name, "gpu-name"), el("b", mib(gpu.used)), meter,
                el("span", `${mib(gpu.total)} · 负载 ${pct(gpu.load)}`, "gpu-bottom"));
    return card;
  }));
  drawRack(gpus, occupied, null, choose);
}

function populate(id, options, all) {
  const select = byId(id);
  const value = select.value;
  const key = JSON.stringify(options);
  if (select.dataset.values === key) return;
  select.dataset.values = key;
  const placeholder = el("option", all);
  placeholder.value = "";
  select.replaceChildren(placeholder, ...options.map(([value, label]) => {
    const option = el("option", label);
    option.value = value;
    return option;
  }));
  if (options.some(option => option[0] === value)) select.value = value;
}

function sorted(rows, kind) {
  const score = kind === "vram" ? vram : row => kind === "runtime" ? (row.started == null ? null : -row.started) : row[kind];
  return [...rows].sort((a, b) => kind === "pid" ? a.pid - b.pid :
    (score(b) ?? -Infinity) - (score(a) ?? -Infinity) || a.pid - b.pid);
}

function pagination(id, page, total, size, change) {
  const max = Math.max(1, Math.ceil(total / size));
  const box = byId(id);
  const back = button("上一页", () => change(page - 1));
  const next = button("下一页", () => change(page + 1));
  back.disabled = page <= 1;
  next.disabled = page >= max;
  box.replaceChildren(back, el("span", `第 ${page} / ${max} 页 · ${total} 条`, "mono dim"), next);
}

function empty(columns) {
  const row = el("tr");
  const cell = el("td", "没有符合条件的记录", "empty");
  cell.colSpan = columns;
  row.append(cell);
  return row;
}

function serviceCaption(service) {
  const confidence = service.verified ? "" : service.preset ? " · 端口预设，模型待核对" : " · 模型待核对";
  return `${service.name} · :${service.port}${confidence}`;
}

function rowOrigins(row, isTask) {
  return isTask ? row.ai_origins || [] : row.ai_origin ? [row.ai_origin] : [];
}

function originCaption(item) {
  const evidence = { agent: "工具本身", ancestry: "父进程链", registered: "启动登记",
    observed: "采样曾确认", manual: "人工补记" };
  return [item.tool, evidence[item.source], item.detached && "疑似遗留", item.pid && `来源 PID ${item.pid}`, item.label]
    .filter(Boolean).join(" · ");
}

function rowMap(rows, kind) {
  return rows.map(row => {
    const tr = el("tr");
    const isTask = kind === "tasks";
    const title = el("td");
    const services = row.services || [];
    const sources = rowOrigins(row, isTask);
    title.append(el("div", isTask ? row.record?.name || row.name : services[0]?.name || row.comm, "job-title"),
                 el("div", isTask ? `PID ${row.pid} · ${row.count} 个进程` : row.command || row.exe || "", "sub mono"));
    for (const service of services) title.append(el("div", serviceCaption(service), "sub service-label"));
    if (sources.length) title.append(el("div", [...new Set(sources.map(item => item.tool))].join(" / "), "sub service-label"));
    const phase = isTask ? row.phase : row.access === "unreadable" ? "不可读取" :
      row.system ? `系统只读 · ${row.state}` : row.access === "partial" ? `部分字段不可读取 · ${row.state}` : row.state || "未知";
    const status = el("td");
    const badge = el("span", phase, `status ${["异常残留", "疑似闲置", "超出预计时间"].includes(phase) ? "attention" : phase === "活跃" ? "ok" : ""}`);
    if (isTask) badge.title = row.activity_basis;
    status.append(badge);
    if (isTask && row.review_reasons?.length) {
      const review = el("div", "后台待核对", "sub");
      review.title = row.review_reasons.join(" · ");
      status.append(review);
    }
    const actions = el("td");
    const actionGroup = el("div", "", "row-actions");
    actionGroup.append(button("详情", () => isTask ? openTask(row) : openProcess(row)));
    if (isTask) actionGroup.append(button("关闭…", () => openTask(row, true), "light-button stop-entry"));
    actions.append(actionGroup);
    if (!isTask) tr.append(el("td", `${row.pid} / ${row.ppid ?? "?"}`, "mono"));
    tr.append(title, el("td", row.user ?? "未知"));
    if (isTask) tr.append(el("td", row.kind));
    tr.append(el("td", pct(row.cpu), "mono"), el("td", bytes(row.rss), "mono"),
              el("td", gpuText(row.gpu), "mono"), el("td", duration(row.started)), status, actions);
    return tr;
  });
}

function renderRows(kind) {
  const prefix = kind === "tasks" ? "task" : "process";
  const isTask = kind === "tasks";
  const source = isTask ? ui.state.jobs : ui.state.processes;
  const users = [...new Set(source.map(row => row.user).filter(Boolean))].sort().map(user => [user, user]);
  populate(`${prefix}-user`, users, "全部账号");
  if (isTask) {
    populate("task-kind", [...new Set(source.map(row => row.kind))].sort().map(kind => [kind, kind]), "所有类别");
    populate("task-gpu", ui.state.gpus.map(gpu => [gpu.uuid, `GPU ${gpu.index}`]), "所有显卡");
  }
  const search = byId(`${prefix}-search`).value.trim().toLowerCase();
  const owner = byId(`${prefix}-user`).value;
  const aiFilter = byId(`${prefix}-origin`).value;
  const rows = sorted(source.filter(row => {
    if (owner && owner !== row.user) return false;
    const origins = rowOrigins(row, isTask);
    if (aiFilter === "unknown" && origins.length) return false;
    if (aiFilter === "ai" && !origins.length) return false;
    if (aiFilter === "leftover" && !origins.some(item => item.detached)) return false;
    if (aiFilter && !["ai", "unknown", "leftover"].includes(aiFilter) &&
        !origins.some(item => item.agent === aiFilter)) return false;
    if (isTask) {
      if (byId("task-kind").value && row.kind !== byId("task-kind").value) return false;
      const phase = byId("task-phase").value;
      if (phase === "review" ? !row.review_reasons?.length : phase && row.phase !== phase) return false;
      if (byId("task-gpu").value && !(row.gpu || []).some(item => item.uuid === byId("task-gpu").value)) return false;
    } else {
      const range = byId("process-scope").value;
      if (range === "user" && row.system !== false) return false;
      if (range === "system" && row.system !== true) return false;
      if (range === "unknown" && row.access !== "unreadable" && row.access !== "partial") return false;
    }
    const serviceTerms = (row.services || []).flatMap(service => [service.name, service.preset, service.entry,
      service.model, service.checkpoint, service.pid, service.port]);
    return !search || [row.pid, row.ppid, row.record?.name, row.record?.owner, row.name, row.search, ...serviceTerms,
      ...origins.map(originCaption),
      row.comm, row.cwd, row.exe, row.command, ...(row.ports || [])].some(value =>
      value != null && String(value).toLowerCase().includes(search));
  }), byId(`${prefix}-sort`).value);
  const maxPage = Math.max(1, Math.ceil(rows.length / PAGE_SIZE));
  ui.page[kind] = Math.min(maxPage, ui.page[kind]);
  const start = (ui.page[kind] - 1) * PAGE_SIZE;
  const current = rows.slice(start, start + PAGE_SIZE);
  const key = JSON.stringify([start, rows.length, current, ui.state.gpus.map(gpu => [gpu.uuid, gpu.index])]);
  byId(`${prefix}-summary`).textContent = `${rows.length} / ${source.length} 项 · 进程 CPU 按单核 100% 计`;
  if (ui.renderKey[kind] === key) return;
  ui.renderKey[kind] = key;
  byId(`${prefix}-rows`).replaceChildren(...(current.length ? rowMap(current, kind) : [empty(9)]));
  pagination(`${prefix}-paging`, ui.page[kind], rows.length, PAGE_SIZE, page => { ui.page[kind] = page; renderRows(kind); });
}

function render() {
  if (ui.view === "overview") renderOverview();
  else if (ui.view === "tasks" || ui.view === "processes") renderRows(ui.view);
}

function dl(items) {
  const node = el("dl");
  for (const [label, value] of items) node.append(el("dt", label), el("dd", value ?? "未知"));
  return node;
}

function dialog(label, title, ...children) {
  const node = byId("dialog");
  byId("dialog-title").textContent = title;
  byId("dialog-label").textContent = label;
  byId("dialog-note").textContent = "";
  byId("dialog-content").replaceChildren(...children);
  if (!node.open) node.showModal();
  node.scrollTop = 0;
}

function processDetails(row) {
  return dl([
    ["Linux 账号", `${row.user ?? "未知"} · UID ${row.uid ?? "?"} · EUID ${row.euid ?? "?"}`],
    ["PID / PPID", `${row.pid} / ${row.ppid ?? "?"}`],
    ["AI 来源", row.ai_origin ? originCaption(row.ai_origin) : "未识别"],
    ["进程组 / 会话", `${row.pgid ?? "?"} / ${row.sid ?? "?"}`],
    ["状态 / 可读性", `${row.state ?? "未知"} · ${{ok:"可读", partial:"部分字段不可读取", unreadable:"不可读取"}[row.access] ?? "未知"}`],
    ["启动命令摘要", row.command], ["可执行文件", row.exe], ["工作目录", row.cwd], ["cgroup", row.cgroup],
    ["启动 / 运行时长", `${fmtDate(row.started)} · ${duration(row.started)}`],
    ["CPU / RSS", `${pct(row.cpu)} · ${bytes(row.rss)} · ${pct(row.ram_pct)} 整机 RAM`], ["VSZ", bytes(row.vsz)],
    ["GPU / 显存", gpuText(row.gpu)], ["监听端口", row.ports == null ? "未知" : row.ports.join(" / ") || "—"],
    ["TCP 已建立", row.tcp], ["磁盘读", `${bytes(row.read_bytes)} · ${bytes(row.read_rate)}/s`],
    ["磁盘写", `${bytes(row.write_bytes)} · ${bytes(row.write_rate)}/s`],
    ["识别依据", row.basis],
  ]);
}

function openProcess(row) {
  const relations = el("div", "", "row-actions relation");
  const parent = ui.state.processes.find(process => process.pid === row.ppid);
  if (parent) relations.append(button(`父进程 PID ${parent.pid}`, () => openProcess(parent)));
  const children = ui.state.processes.filter(process => process.ppid === row.pid);
  const task = ui.state.jobs.find(group => group.pids.includes(row.pid));
  if (task) relations.append(button("所属任务", () => openTask(task)));
  dialog("PROCESS", row.comm, processDetails(row), relations,
         ...(children.length ? [fold(`子进程 · ${children.length}`, tree(children))] : []));
}

function fold(title, content, open = false) {
  const details = el("details", "", "detail-fold");
  details.open = open;
  details.append(el("summary", title), content);
  return details;
}

function tree(rows) {
  const index = new Map(rows.map(row => [row.pid, row]));
  const children = new Map();
  for (const row of rows) {
    if (!children.has(row.ppid)) children.set(row.ppid, []);
    children.get(row.ppid).push(row);
  }
  const root = el("ul", "", "tree");
  const seen = new Set();
  const add = (row, list) => {
    if (seen.has(row.pid)) return;
    seen.add(row.pid);
    const item = el("li");
    item.append(button(`PID ${row.pid} · ${row.comm}`, () => openProcess(row)),
                el("small", `CPU ${pct(row.cpu)} · RSS ${bytes(row.rss)} · ${gpuText(row.gpu)}`, "dim"));
    list.append(item);
    const nested = el("ul");
    for (const child of children.get(row.pid) || []) add(child, nested);
    if (nested.children.length) item.append(nested);
  };
  for (const row of rows) if (!index.has(row.ppid)) add(row, root);
  return root;
}

function formField(form, caption, name, { value = "", max = 100, required = false, type = "text", options } = {}) {
  const label = el("label", caption);
  const input = document.createElement(options ? "select" : "input");
  if (options) {
    for (const option of options) {
      const [key, text] = Array.isArray(option) ? option : [option, option];
      const item = el("option", text);
      item.value = key;
      input.append(item);
    }
  } else {
    input.type = type;
    if (type === "text") input.maxLength = max;
  }
  input.name = name;
  input.value = value ?? "";
  input.required = required;
  label.append(input);
  form.append(label);
  return input;
}

async function working(operation) {
  if (ui.acting) return;
  ui.acting = true;
  const controls = [...byId("dialog-content").querySelectorAll("button:not(:disabled)")];
  controls.forEach(control => { control.disabled = true; });
  byId("dialog-note").textContent = "正在向 113 核对，请稍候…";
  try {
    await operation();
  } catch (error) {
    byId("dialog-note").textContent = error.message;
    if (error.status === 401) loggedOut(error.message);
  } finally {
    ui.acting = false;
    controls.forEach(control => { control.disabled = false; });
  }
}

function registration(task) {
  const form = el("form", "", "editor");
  const record = task.record || {};
  for (const [caption, key, maximum] of [["任务名", "name", 100], ["项目", "project", 100], ["用途", "purpose", 360],
    ["登记负责人", "owner", 100], ["备注", "note", 500]]) {
    formField(form, caption, key, { value: key === "name" ? record.name || task.name : record[key], max: maximum, required: key === "name" });
  }
  formField(form, "人工补记 AI 来源", "ai_agent", {
    value: record.ai_agent || "", options: [["", "未补记"], ["codex", "Codex"], ["claude", "Claude Code"],
      ["gemini", "Gemini CLI"], ["opencode", "OpenCode"], ["aider", "Aider"], ["other", "其他 AI"]],
  });
  const minutes = record.deadline ? Math.max(0, Math.ceil((record.deadline - Date.now() / 1000) / 60)) : 0;
  const time = formField(form, "预计再运行（分钟）", "minutes", { type: "number", value: minutes || "" });
  time.min = 1; time.max = 43200;
  form.append(el("button", "保存登记"));
  form.addEventListener("submit", event => {
    event.preventDefault();
    working(async () => {
      const values = Object.fromEntries(new FormData(form));
      const result = await api("/api/register", { ...values, id: task.id, minutes: values.minutes ? Number(values.minutes) : null });
      toast(result.message);
      byId("dialog").close();
      await refresh();
    });
  });
  return form;
}

function openTask(task, focusClose = false) {
  const rows = ui.state.processes.filter(row => task.pids.includes(row.pid));
  const record = task.record;
  const services = task.services || [];
  const summary = dl([
    ["Linux 所属账号", task.user], ["登记负责人", record?.owner || "未填写"], ["登记人 / 最近修改", record ? `${record.registered_by} / ${record.updated_by}` : "未登记"],
    ["根 PID / 进程数", `${task.pid} / ${task.count}`], ["类型 / 识别依据", `${task.kind} · ${task.basis}`],
    ["AI 来源", [...new Set((task.ai_origins || []).map(originCaption))].join(" / ") || "未识别"],
    ["后台核对依据", task.review_reasons?.join(" · ") || "—"],
    ["tmux 会话", task.tmux?.map(pane => `${pane.target}（${pane.attached ? "有客户端" : "无客户端"}）`).join(" / ") || "—"],
    ["项目 / 用途", record ? `${record.project || "—"} · ${record.purpose || "—"}` : "未登记"],
    ["CPU / RAM RSS", `${pct(task.cpu)} · ${bytes(task.rss)}`], ["GPU / 显存", gpuText(task.gpu)],
    ["监听端口 / 运行时长", `${task.ports.join(" / ") || (task.network_complete ? "—" : "部分未知")} · ${duration(task.started)}`],
    ["状态 / 判断依据", `${task.phase} · ${task.activity_basis}`],
    ["预计结束", record?.deadline ? fmtDate(record.deadline) : "未设置"],
  ]);
  const controls = el("div", "", "stop-controls");
  const preflight = button("关闭预检（Dry Run）", () => planStop({ id: task.id }), "danger");
  const blocked = !ui.state.helper_ready ? "特权代理当前不可用。" :
    !ui.state.stop_supported ? "后台无法使用 pidfd。" :
    ui.state.stop_owner && task.uid !== ui.state.stop_owner_uid
      ? "此任务属于另一 Linux 账号。安装特权代理后才能跨账号关闭。" :
    ui.state.stop_owner && !ui.state.stop_authorized
      ? `此模式仅允许 ${ui.state.stop_owner} 本人关闭该账号自己的任务。` :
    !ui.state.stop_authorized ? "请通过个人 SSH 账号重新登录并核对两处成员名单。" :
    task.protected_candidate ? "管理台保护登录和会话进程。请选择任务程序本身。" : "";
  preflight.disabled = Boolean(blocked);
  const attached = el("div", "", "service-cards");
  let firstSingle = null;
  for (const service of services) {
    const entry = el("div", "", "service-card");
    entry.append(el("strong", serviceCaption(service)),
      dl([["进程 / 启动脚本", `PID ${service.pid} · ${service.entry}`],
          ["模型路径", service.model ?? "启动参数中未读取到"],
          ["权重", service.checkpoint ?? "启动参数中未读取到"],
          ["识别依据", service.verified ? "实际监听端口与启动参数一致，模型名由路径或权重识别" :
            "请核对实际 PID、监听端口和启动参数"]]));
    if (service.single_close) {
      const single = button("仅关闭此推理服务…",
        () => planStop({ id: service.id, port: service.port }, "/api/plan-service"), "danger");
      single.disabled = Boolean(blocked);
      if (!firstSingle) firstSingle = single;
      entry.append(single, el("p", "单进程预检会核对监听归属和子进程。允许关闭时只向这个 PID 发送信号。", "dim"));
    }
    attached.append(entry);
  }
  controls.append(preflight, el("p", blocked || "整个任务的预检是只读操作，会核对独立边界及所有目标 PID。", "dim"));
  dialog("TASK", record?.name || task.name, summary, attached, controls, fold(`进程树 · ${task.count}`, tree(rows)),
         fold("登记任务", registration(task), !record && !focusClose));
  if (focusClose && !preflight.disabled) (firstSingle || preflight).focus();
}

function sampleDetails(snapshot) {
  const sum = snapshot?.summary || {};
  return dl([
    ["采样时间", fmtDate(snapshot?.at)], ["CPU 指标时间", fmtDate(snapshot?.sampled_at)],
    ["进程数", sum.count], ["CPU / RAM RSS", `${pct(sum.cpu)} · ${bytes(sum.rss)}`],
    ["GPU / 显存", gpuText(sum.gpu)], ["已建立连接", sum.tcp],
    ["监听端口", sum.ports?.join(" / ") || (sum.network_complete ? "—" : "未知")],
  ]);
}

function resultDetails(result) {
  const after = result.after;
  const block = el("div");
  block.append(sampleDetails(after));
  for (const [port, released] of Object.entries(after.port_release || {})) {
    block.append(el("p", `:${port} · ${released == null ? "端口状态未知" : released ? "已无监听" : "仍有监听"}`));
  }
  const held = after.original_pid_gpu_reported;
  if ("original_pid_gpu_reported" in after) {
    block.append(el("p", held == null ? "GPU 进程状态未知" : held.length ?
      `仍报告 GPU 占用的原 PID：${held.join(" / ")}` : "原 PID 已无 NVIDIA 计算显存记录"));
  }
  for (const row of after.processes || []) {
    block.append(el("p", `残留 PID ${row.pid} · ${row.user ?? "未知"} · ${row.comm} · RSS ${bytes(row.rss)} · ${gpuText(row.gpu)}`));
  }
  return block;
}

function planStop(payload, endpoint = "/api/plan") {
  working(async () => {
    const plan = await api(endpoint, payload);
    const label = el("p", `真实 Linux 账号 ${plan.user} · PID ${plan.pid} · ${plan.boundary} · 预检有效 ${plan.expires_in} 秒`, "notice");
    const form = el("form", "", "editor confirm-stop");
    formField(form, "操作原因", "reason", { required: true, max: 240 });
    formField(form, "口头确认对象", "confirmed_with", { required: true });
    formField(form, "确认方式", "method", { value: "当面", options: ["当面", "电话", "语音"] });
    formField(form, "备注（可选）", "note", { max: 500 });
    const key = `${plan.mode} ${plan.confirmation_pid}`;
    const typed = formField(form, `输入 ${key}`, "typed", { required: true, max: 48 });
    typed.autocomplete = "off";
    const line = el("label", "", "checkbox");
    const permission = document.createElement("input");
    permission.type = "checkbox"; permission.required = true;
    line.append(permission, el("span", "我已与任务负责人进行口头沟通，并获得本次关闭许可。"));
    const connected = el("label", "", "checkbox");
    const interrupt = document.createElement("input");
    interrupt.type = "checkbox";
    connected.append(interrupt, el("span", "如果任务有已建立的 TCP 连接，或连接数未知，我确认允许中断。"));
    const submit = el("button", plan.mode === "SIGKILL" ? "强制关闭已核实残留" : "确认关闭任务", "danger");
    form.append(line, connected, el("p", "该记录是操作人的声明。发送停止信号前会再次核对进程。", "dim"), submit);
    const targets = el("ul", "", "plain-list");
    for (const row of plan.before.processes) targets.append(el("li", `PID ${row.pid} · ${row.comm} · CPU ${pct(row.cpu)} · RSS ${bytes(row.rss)}`));
    form.addEventListener("submit", event => {
      event.preventDefault();
      working(async () => {
        const payload = { ...Object.fromEntries(new FormData(form)), plan: plan.plan, permission: permission.checked,
          interrupt_connections: interrupt.checked };
        const result = await api("/api/execute", payload);
        const controls = [];
        if (result.report) controls.push(button("复核残留并申请强制关闭", () => planStop({ report: result.report }), "danger"));
        dialog("RESULT", result.message, resultDetails(result), ...controls);
        await refresh();
      });
    });
    dialog(plan.mode === "SIGKILL" ? "FORCE STOP" : "DRY RUN", plan.name, label,
           el("p", `已运行 ${duration(plan.before.processes.find(row => row.pid === plan.pid)?.started)}`, "dim"),
           sampleDetails(plan.before), fold("核实的目标进程", targets, true), form);
  });
}

function auditDetails(record) {
  const data = record.data;
  const items = [dl([
    ["节点 / 时间", `${record.node} · ${fmtDate(record.at)}`], ["操作人", record.actor], ["真实 Linux 账号", record.owner || "未记录"],
    ["操作 / 信号", `${record.action} · ${data.signal || "—"}`], ["结果", data.result || "—"], ["PID / 请求 ID", `${data.pid ?? "—"} · ${data.request_id ?? "—"}`],
    ["原因", data.reason || "—"], ["确认对象 / 方式", data.confirmed_with ? `${data.confirmed_with} · ${data.method}` : "—"],
    ["声明时间", data.confirmed_at ? fmtDate(data.confirmed_at) : "—"], ["备注", data.note || "—"],
  ])];
  if (data.before?.summary) items.push(el("h3", "关闭前"), sampleDetails(data.before));
  if (data.after?.summary) items.push(el("h3", "关闭后"), resultDetails({ after: data.after }));
  items.push(fold("完整记录", el("pre", JSON.stringify(data, null, 2)), false));
  return items;
}

async function loadAudit() {
  const request = ++ui.auditRequest;
  const params = new URLSearchParams(ui.auditFilters);
  params.set("page", ui.page.audit);
  try {
    const result = await api(`/api/audit?${params}`);
    if (request !== ui.auditRequest || ui.view !== "audit") return;
    const rows = result.entries.map(entry => {
      const row = el("tr");
      const actions = el("td");
      actions.append(button("查看", async () => {
        try {
          const data = await api(`/api/audit/${encodeURIComponent(entry.id)}`);
          dialog("AUDIT", data.task, ...auditDetails(data));
        } catch (error) { toast(error.message); }
      }));
      row.append(el("td", fmtDate(entry.at), "mono"), el("td", entry.actor), el("td", entry.owner || "—"),
                 el("td", entry.task), el("td", entry.action), actions);
      return row;
    });
    byId("audit-rows").replaceChildren(...(rows.length ? rows : [empty(6)]));
    byId("audit-summary").textContent = `共有 ${result.total} 条匹配记录`;
    pagination("audit-paging", result.page, result.total, result.size, page => { ui.page.audit = page; loadAudit(); });
  } catch (error) {
    byId("audit-summary").textContent = error.message;
  }
}

document.querySelectorAll("nav [data-page]").forEach(control =>
  control.addEventListener("click", () => setView(control.dataset.page)));
byId("refresh").addEventListener("click", () => ui.view === "audit" ? loadAudit() : refresh());
byId("dialog-close").addEventListener("click", () => { if (!ui.acting) byId("dialog").close(); });
byId("dialog").addEventListener("cancel", event => { if (ui.acting) event.preventDefault(); });
for (const [kind, ids] of [["tasks", ["task-search", "task-user", "task-sort", "task-kind", "task-gpu", "task-phase", "task-origin"]],
  ["processes", ["process-search", "process-user", "process-sort", "process-scope", "process-origin"]]]) {
  for (const id of ids) byId(id).addEventListener(id.endsWith("search") ? "input" : "change", () => {
    ui.page[kind] = 1;
    if (ui.state && !ui.state.waiting) renderRows(kind);
  });
}
byId("audit-filter").addEventListener("submit", event => {
  event.preventDefault();
  const filters = new URLSearchParams();
  for (const [key, value] of new FormData(event.target)) {
    if (value) filters.set(key, key === "from" || key === "to" ? new Date(value).getTime() / 1000 : value);
  }
  ui.auditFilters = filters;
  ui.page.audit = 1;
  loadAudit();
});
byId("export").addEventListener("click", async () => {
  try {
    const response = await fetchAPI(`/api/export?${ui.auditFilters}`);
    const url = URL.createObjectURL(await response.blob());
    const anchor = el("a");
    anchor.href = url; anchor.download = "nero-audit.csv";
    anchor.click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  } catch (error) { toast(error.message); }
});

async function start() {
  const ticket = new URLSearchParams(location.hash.slice(1)).get("login");
  if (ticket) {
    history.replaceState(null, "", location.pathname);
    try {
      const login = await api("/api/login", { ticket });
      ui.token = login.token;
      sessionStorage.setItem("nero-resource-token", ui.token);
    } catch (error) { return loggedOut(error.message); }
  }
  await refresh();
  setInterval(() => { if (ui.token) refresh(); }, 5500);
}
start();
