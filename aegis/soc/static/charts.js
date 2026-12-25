/* AEGIS SOC - small hand-made charts (SVG built with DOM APIs, no chart library, works offline). */
import { h, svg, setWidth } from "./dom.js";

/** Round a maximum up to 1, 2 or 5 x 10^k so the axis gets readable ticks. */
export function niceMax(value) {
  if (!(value > 0)) return 1;
  const p = 10 ** Math.floor(Math.log10(value));
  const n = value / p;
  return (n <= 1 ? 1 : n <= 2 ? 2 : n <= 5 ? 5 : 10) * p;
}

/**
 * Time-series line/area chart.
 *   points : [{t: epoch seconds, <key>: number, ...}]
 *   series : [{key, label, cls, area}]   (cls -> CSS colour class, e.g. "s-total")
 * Drawn at the real pixel width of its container (`width`), so text is never stretched.
 */
export function timelineChart(points, { series, width = 900, height = 230, formatX, formatY, emptyText = "", ariaLabel = "" }) {
  const W = Math.max(320, Math.floor(width));
  const H = height;
  const L = 48;
  const R = 14;
  const T = 12;
  const B = 26;
  const n = points.length;
  const values = points.flatMap((p) => series.map((s) => Number(p[s.key]) || 0));
  const maxY = niceMax(Math.max(0, ...values));
  const plotW = W - L - R;
  const xAt = (i) => L + (n <= 1 ? plotW / 2 : (i * plotW) / (n - 1));
  const yAt = (v) => T + (H - T - B) * (1 - v / maxY);

  const root = svg("svg", { class: "chart-svg", width: W, height: H, viewBox: `0 0 ${W} ${H}`, role: "img", "aria-label": ariaLabel });
  for (let k = 0; k <= 4; k += 1) {                                  // horizontal grid + y axis labels
    const v = (maxY * k) / 4;
    const y = yAt(v).toFixed(1);
    root.append(
      svg("line", { class: "chart-grid", x1: L, x2: W - R, y1: y, y2: y }),
      svg("text", { class: "chart-axis", x: L - 8, y: Number(y) + 4, "text-anchor": "end" }, formatY(v)),
    );
  }
  const every = Math.max(1, Math.ceil(n / Math.max(2, Math.floor(plotW / 96))));
  for (let i = 0; i < n; i += every) {                              // x axis labels (time)
    root.append(svg("text", { class: "chart-axis", x: xAt(i).toFixed(1), y: H - 8, "text-anchor": "middle" }, formatX(points[i].t)));
  }
  for (const s of series) {
    const d = points.map((p, i) => `${i ? "L" : "M"}${xAt(i).toFixed(1)} ${yAt(Number(p[s.key]) || 0).toFixed(1)}`).join(" ");
    if (!d) continue;
    if (s.area && n > 1) {
      const base = yAt(0).toFixed(1);
      root.append(svg("path", { class: `chart-area ${s.cls}`, d: `${d} L${xAt(n - 1).toFixed(1)} ${base} L${xAt(0).toFixed(1)} ${base} Z` }));
    }
    root.append(svg("path", { class: `chart-line ${s.cls}`, d }));
  }

  // Hover: vertical cross-hair + tooltip with the values of the nearest bucket.
  const cross = svg("line", { class: "chart-cross", x1: 0, x2: 0, y1: T, y2: H - B, visibility: "hidden" });
  const overlay = svg("rect", { class: "chart-overlay", x: L, y: T, width: plotW, height: H - T - B });
  root.append(cross, overlay);
  const tip = h("div", { class: "chart-tip", hidden: true });
  if (n > 0) {
    overlay.addEventListener("mousemove", (ev) => {
      const box = root.getBoundingClientRect();
      const mx = ((ev.clientX - box.left) * W) / Math.max(1, box.width);
      const i = Math.max(0, Math.min(n - 1, Math.round(((mx - L) / plotW) * (n - 1))));
      const p = points[i];
      const x = xAt(i).toFixed(1);
      cross.setAttribute("x1", x);
      cross.setAttribute("x2", x);
      cross.setAttribute("visibility", "visible");
      tip.replaceChildren(
        h("div", { class: "chart-tip-time" }, formatX(p.t, true)),
        ...series.map((s) => h("div", { class: "chart-tip-row" }, h("span", { class: `swatch ${s.cls}` }), `${s.label}: ${formatY(Number(p[s.key]) || 0)}`)),
      );
      tip.hidden = false;
      const px = (xAt(i) / W) * box.width;
      tip.style.left = `${Math.max(0, Math.min(box.width - 170, px + 14))}px`;   // CSSOM: allowed by the CSP
    });
    overlay.addEventListener("mouseleave", () => {
      cross.setAttribute("visibility", "hidden");
      tip.hidden = true;
    });
  }
  const legend = h("div", { class: "chart-legend" },
    series.map((s) => h("span", { class: "legend-item" }, h("span", { class: `swatch ${s.cls}` }), s.label)));
  const wrap = h("div", { class: "chart" }, root, tip, legend);
  if (!values.some((v) => v > 0)) wrap.append(h("div", { class: "chart-empty" }, emptyText));
  return wrap;
}

/** Horizontal bars: items = [{label, value, cls, title}] (cls = fill colour class). */
export function hbars(items, { formatValue = String, emptyText = "" } = {}) {
  if (!items.length) return h("div", { class: "empty" }, emptyText);
  const max = Math.max(1, ...items.map((it) => it.value));
  return h("div", { class: "hbars" }, items.map((it) => {
    const fill = setWidth(h("span", { class: ["hbar-fill", it.cls] }), (100 * it.value) / max);
    return h("div", { class: "hbar-row", title: it.title || null },
      h("span", { class: "hbar-label" }, it.label),
      h("span", { class: "hbar-track" }, fill),
      h("span", { class: "hbar-value" }, formatValue(it.value)));
  }));
}

/** Small inline meter for a 0..1 value (probabilities, rates, confidence). */
export function meter(fraction, cls = "", wide = false) {
  const fill = setWidth(h("span", { class: ["meter-fill", cls] }), 100 * (Number(fraction) || 0));
  return h("span", { class: ["meter", wide && "wide"] }, fill);
}
