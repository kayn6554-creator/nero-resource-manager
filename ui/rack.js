"use strict";

// Isometric cutaway. The drive sleds are selected by the same card UUIDs as the inventory.
function drawRack(gpus, occupancy, selected, onSelect) {
  const container = document.getElementById("rack");
  if (!gpus.length) {
    const message = document.createElement("p");
    message.className = "dim";
    message.textContent = "等待 GPU 指标";
    container.replaceChildren(message);
    return;
  }
  const n = gpus.length;
  const width = Math.max(115, n * 29 + 13);
  const color = {
    base: ["#313b40", "#222a30", "#161d21"],
    rail: ["#57666c", "#3c494f", "#293439"],
    board: ["#304f4e", "#24413f", "#182c2d"],
    plate: ["#7b9395", "#4d6266", "#334649"],
    sink: ["#667b7e", "#43565c", "#2d3b40"],
    socket: ["#34484d", "#243539", "#142025"],
  };
  const point = (x, y, z) => [x - y * .68, y * .41 + x * .24 - z];
  const poly = (points, fill, css = "") =>
    `<polygon class="${css}" points="${points.map(p => point(...p).join(",")).join(" ")}" fill="${fill}"/>`;
  function solid(x, y, z, w, d, h, palette) {
    return poly([[x,y+d,z],[x+w,y+d,z],[x+w,y+d,z+h],[x,y+d,z+h]], palette[1]) +
           poly([[x+w,y,z],[x+w,y+d,z],[x+w,y+d,z+h],[x+w,y,z+h]], palette[2]) +
           poly([[x,y,z+h],[x+w,y,z+h],[x+w,y+d,z+h],[x,y+d,z+h]], palette[0]);
  }
  function screw(x, y, z) {
    const [cx, cy] = point(x, y, z);
    return `<ellipse cx="${cx}" cy="${cy}" rx="1.2" ry=".66" fill="#172327" stroke="#9da9a9" stroke-width=".2"/>`;
  }
  let content = solid(3, 4, -4, 11, 10, 4, color.rail) +
    solid(width - 14, 4, -4, 11, 10, 4, color.rail) +
    solid(3, 62, -4, 11, 10, 4, color.rail) +
    solid(width - 14, 62, -4, 11, 10, 4, color.rail) +
    solid(0, 0, 0, width, 76, 7, color.base) +
    solid(2, 2, 7, width - 4, 6, 8, color.rail) +
    solid(1, 8, 7, 4, 61, 5, color.rail) +
    solid(width - 5, 8, 7, 4, 61, 5, color.rail);
  for (let index = 0; index < n; index++) {
    const gpu = gpus[index];
    const x = index * 29 + 9;
    const active = occupancy === null ? null : occupancy.has(gpu.uuid);
    const lamp = active === null ? "#bb9759" : active ? "#77e2d0" : "#657981";
    const [cx, cy] = point(x + 12, 63, 19);
    let card = solid(x - 2, 8, 7, 28, 62, 2, color.socket) +
      solid(x, 9, 9, 24, 57, 3, color.board) +
      solid(x + 2, 12, 12, 20, 39, 2, color.plate) +
      solid(x + 3, 14, 14, 18, 28, 5, color.sink);
    for (let fin = 0; fin < 7; fin++) {
      card += solid(x + 3 + fin * 2.7, 14, 19, 1.05, 28, 2, color.sink);
    }
    for (const [sx, sy] of [[x+3,13],[x+21,13],[x+3,49],[x+21,49]]) {
      card += screw(sx, sy, 14.05);
    }
    card += solid(x + 2, 53, 12, 20, 4, 3, color.socket) +
      solid(x, 59, 12, 24, 8, 5, color.rail) +
      solid(x + 4, 61, 17, 16, 4, 2, color.socket) +
      `<ellipse class="slot-led" cx="${cx}" cy="${cy}" rx="3.55" ry="1.85" fill="${lamp}"/>` +
      poly([[x-1,8,21],[x+25,8,21],[x+25,68,21],[x-1,68,21]], "transparent", "card-outline");
    content += `<g data-card="${index}" role="button" tabindex="0" aria-label="筛选 GPU ${gpu.index}" aria-pressed="${selected === gpu.uuid}">${card}</g>`;
  }
  content += solid(0, 71, 7, width, 5, 6, color.rail);
  for (let x = 7; x < width - 3; x += 7) {
    content += solid(x, 72, 13, 2.7, 1.6, .8, color.socket);
  }
  container.innerHTML = `<svg viewBox="-58 -28 ${width + 65} ${76 + width * .24}" aria-label="计算卡托和状态指示灯">${content}</svg>`;
  container.querySelectorAll("[data-card]").forEach(card => {
    const choose = () => onSelect(gpus[Number(card.dataset.card)].uuid);
    card.addEventListener("click", choose);
    card.addEventListener("keydown", event => {
      if (event.key === "Enter" || event.key === " ") {
        event.preventDefault();
        choose();
      }
    });
  });
}
