"use strict";
// The 3D view: all stages as spheres. Drag to turn, scroll to zoom, right-drag to move, click to open.

const Space = (() => {
  const canvas = document.getElementById("canvas-3d");
  const ctx = canvas.getContext("2d");
  const still = window.matchMedia("(prefers-reduced-motion: reduce)");
  const now = { rotX: 0.3, rotY: -0.25, dist: 720, panX: 25, panY: 0 };
  const goal = { ...now };
  const centers = { oauth: -230, api_key: 40, session: 290 };
  const nodes = Object.entries(FLOWS).flatMap(([category, stages]) =>
    stages.map((stage, i) => ({
      category,
      stage,
      x: centers[category] + (i - (stages.length - 1) / 2) * 75,
      y: Math.sin(i * 1.5) * 40,
      z: Math.cos(i * 1.8) * 50,
    })),
  );
  const RADIUS = 15;
  let frame = null;
  let pulse = 0;
  let width = 0;
  let height = 0;
  let hovered = null;
  let drag = null;

  function project({ x, y, z }) {
    const [cx, cy] = [x - now.panX, y - now.panY];
    const x1 = cx * Math.cos(now.rotY) + z * Math.sin(now.rotY);
    const z1 = -cx * Math.sin(now.rotY) + z * Math.cos(now.rotY);
    const y2 = cy * Math.cos(now.rotX) - z1 * Math.sin(now.rotX);
    const depth = cy * Math.sin(now.rotX) + z1 * Math.cos(now.rotX) + now.dist;
    // Fit the whole picture on narrow screens too.
    const scale = Math.min(650, width * 0.85) / Math.max(1, depth);
    return { x: width / 2 + x1 * scale, y: height / 2 + y2 * scale, scale, depth };
  }

  function resize() {
    const box = canvas.getBoundingClientRect();
    const ratio = window.devicePixelRatio || 1;
    [width, height] = [box.width, box.height];
    const [w, h] = [Math.round(width * ratio), Math.round(height * ratio)];
    if (canvas.width !== w || canvas.height !== h) [canvas.width, canvas.height] = [w, h];
    ctx.setTransform(ratio, 0, 0, ratio, 0, 0);
  }

  function circle(x, y, r, fill) {
    ctx.beginPath();
    ctx.arc(x, y, r, 0, Math.PI * 2);
    ctx.fillStyle = fill;
    ctx.fill();
  }

  function line(from, to, color, thickness) {
    const [a, b] = [project(from), project(to)];
    if (a.depth < 50 || b.depth < 50) return;
    ctx.strokeStyle = color;
    ctx.lineWidth = thickness;
    ctx.beginPath();
    ctx.moveTo(a.x, a.y);
    ctx.lineTo(b.x, b.y);
    ctx.stroke();
  }

  function draw() {
    resize();
    for (const key of Object.keys(now)) now[key] += (goal[key] - now[key]) * (still.matches ? 1 : 0.1);
    if (!still.matches) pulse = (pulse + 0.01) % 1;

    ctx.fillStyle = "#0b1220";
    ctx.fillRect(0, 0, width, height);
    for (let g = -400; g <= 400; g += 80) {
      line({ x: g, y: 100, z: -240 }, { x: g, y: 100, z: 240 }, "#2a374d66", 1);
      if (Math.abs(g) <= 240) line({ x: -400, y: 100, z: g }, { x: 400, y: 100, z: g }, "#2a374d66", 1);
    }
    nodes.forEach((node, i) => {
      const next = nodes[i + 1];
      if (next?.category !== node.category) return;
      line(node, next, "#64748b88", 2);
      const p = project({
        x: node.x + (next.x - node.x) * pulse,
        y: node.y + (next.y - node.y) * pulse,
        z: node.z + (next.z - node.z) * pulse,
      });
      if (p.depth > 20) circle(p.x, p.y, 3 * p.scale, statusOf(next.stage.probes).look.color);
    });
    nodes
      .map((node) => ({ node, p: project(node) }))
      .filter(({ p }) => p.depth > 20)
      .sort((a, b) => b.p.depth - a.p.depth)
      .forEach(({ node, p }) => drawNode(node, p));
    frame = requestAnimationFrame(draw);
  }

  function drawNode(node, p) {
    const { look, text } = statusOf(node.stage.probes);
    const r = Math.max(7, RADIUS * p.scale);
    const ball = ctx.createRadialGradient(p.x - r * 0.3, p.y - r * 0.3, r * 0.1, p.x, p.y, r);
    ball.addColorStop(0, look.color);
    ball.addColorStop(1, look.dark);
    circle(p.x, p.y, r * 1.7, `${look.color}22`);
    circle(p.x, p.y, r, ball);
    if (node.stage === state.stage || node === hovered) {
      ctx.strokeStyle = node.stage === state.stage ? "#38bdf8" : "#ffffff";
      ctx.lineWidth = 3;
      ctx.beginPath();
      ctx.arc(p.x, p.y, r + 5, 0, Math.PI * 2);
      ctx.stroke();
    }
    const size = Math.max(9, Math.min(14, 11 * p.scale));
    ctx.textAlign = "center";
    ctx.font = `600 ${size}px system-ui, sans-serif`;
    ctx.fillStyle = "#f8fafc";
    ctx.fillText(node.stage.name, p.x, p.y + r + size + 6);
    ctx.fillStyle = look.color;
    ctx.fillText(text, p.x, p.y + r + size * 2 + 9);
  }

  function nodeAt(event) {
    const box = canvas.getBoundingClientRect();
    const [x, y] = [event.clientX - box.left, event.clientY - box.top];
    let best = null;
    for (const node of nodes) {
      const p = project(node);
      const distance = Math.hypot(p.x - x, p.y - y);
      if (distance < RADIUS * p.scale + 10 && (!best || distance < best.distance)) best = { node, distance };
    }
    return best?.node ?? null;
  }

  canvas.addEventListener("pointerdown", (event) => {
    drag = { x: event.clientX, y: event.clientY, moved: 0, pan: event.button === 2 || event.shiftKey };
    canvas.setPointerCapture(event.pointerId);
  });
  canvas.addEventListener("pointermove", (event) => {
    if (!drag) {
      hovered = nodeAt(event);
      canvas.style.cursor = hovered ? "pointer" : "grab";
      return;
    }
    const [dx, dy] = [event.clientX - drag.x, event.clientY - drag.y];
    Object.assign(drag, { x: event.clientX, y: event.clientY, moved: drag.moved + Math.abs(dx) + Math.abs(dy) });
    if (drag.pan) {
      goal.panX -= dx * 0.8;
      goal.panY -= dy * 0.8;
    } else {
      goal.rotY += dx * 0.008;
      goal.rotX = Math.max(-1.2, Math.min(1.2, goal.rotX + dy * 0.008));
    }
  });
  canvas.addEventListener("pointerup", (event) => {
    const node = drag && !drag.pan && drag.moved < 5 ? nodeAt(event) : null;
    drag = null;
    if (node) select(node.category, node.stage);
  });
  canvas.addEventListener("pointercancel", () => (drag = null));
  canvas.addEventListener("contextmenu", (event) => event.preventDefault());
  canvas.addEventListener(
    "wheel",
    (event) => {
      event.preventDefault();
      goal.dist = Math.max(250, Math.min(1200, goal.dist + event.deltaY * 0.6));
    },
    { passive: false },
  );

  return {
    start() {
      if (frame === null) frame = requestAnimationFrame(draw);
    },
    stop() {
      cancelAnimationFrame(frame);
      frame = null;
    },
  };
})();
