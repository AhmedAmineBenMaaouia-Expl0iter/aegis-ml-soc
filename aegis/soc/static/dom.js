/* AEGIS SOC - DOM helpers.
 *
 * SECURITY RULE OF THIS USER INTERFACE
 * ------------------------------------
 * The dashboard displays data that comes straight from attackers: URL paths, query strings, POST
 * bodies, User-Agents, usernames, signature matches - and AI answers that may quote them. Those
 * strings contain things like <script>alert(1)</script> or <img src=x onerror=...> on purpose.
 *
 * If such a string were handed to the browser's HTML parser, the attacker's code would run inside
 * the SOC with the analyst's privileges (stored XSS): it could unblock itself or switch the IPS off.
 * So this UI NEVER builds HTML from strings. Every element is created with document.createElement()
 * through h() below, and every piece of text becomes a Text node (textContent semantics): the
 * browser displays "<script>" as the characters < s c r i p t >, it never interprets them.
 * A unit test (tests/test_soc.py) greps every JS file for the HTML-parsing DOM APIs.
 *
 * Second line of defence: the server sends a Content-Security-Policy that forbids inline scripts,
 * inline event handlers and inline styles, so even a mistake here could not execute injected code.
 */

const SVG_NS = "http://www.w3.org/2000/svg";
const URL_ATTRIBUTES = new Set(["href", "src", "action", "formaction", "poster", "xlink:href"]);
// style="" would be blocked by the CSP anyway; srcdoc embeds raw HTML: both are refused outright.
const FORBIDDEN_ATTRIBUTES = new Set(["style", "srcdoc"]);

/**
 * Return a URL that is safe to put in href/src, or null.
 * Allowed: same-site paths ("/reports/x.png", never "//host" or backslashes), fragments ("#/alerts"),
 * and absolute http(s) URLs. Everything else (javascript:, data:, vbscript:, file: ...) is refused.
 */
export function safeUrl(value) {
  if (value === null || value === undefined) return null;
  const str = String(value).trim();
  if (!str || str.includes("\\")) return null;
  if (str.startsWith("#")) return str;
  if (str.startsWith("/") && !str.startsWith("//")) return str;
  return httpUrl(str);
}

/** Absolute http:// or https:// URL (normalised by the URL parser), else null. */
export function httpUrl(value) {
  try {
    const u = new URL(String(value));
    return u.protocol === "http:" || u.protocol === "https:" ? u.href : null;
  } catch (_err) {
    return null;
  }
}

function applyAttributes(el, attrs) {
  if (!attrs) return;
  for (const [key, value] of Object.entries(attrs)) {
    if (value === null || value === undefined || value === false) continue;
    if (FORBIDDEN_ATTRIBUTES.has(key)) throw new Error(`attribute ${key} is not allowed (CSP / XSS policy)`);
    if (key === "class") {
      const cls = Array.isArray(value) ? value.filter(Boolean).join(" ") : String(value);
      if (cls) el.setAttribute("class", cls);
    } else if (key === "dataset") {
      for (const [k, v] of Object.entries(value)) el.dataset[k] = String(v);
    } else if (key.startsWith("on")) {
      // Event handlers must be functions: a string handler would be code built from data.
      if (typeof value !== "function") throw new Error(`event handler ${key} must be a function`);
      el.addEventListener(key.slice(2).toLowerCase(), value);
    } else if (URL_ATTRIBUTES.has(key)) {
      const url = safeUrl(value);
      if (url) el.setAttribute(key, url);
    } else {
      el.setAttribute(key, value === true ? "" : String(value));
    }
  }
}

function appendChildren(el, children) {
  for (const child of children.flat(Infinity)) {
    if (child === null || child === undefined || child === false) continue;
    // Strings and numbers become Text nodes: never parsed as markup.
    el.append(child instanceof Node ? child : document.createTextNode(String(child)));
  }
}

/** Create an HTML element: h("a", {href: "#/alerts", class: "x", onclick: fn}, "text", childNode, [...]) */
export function h(tag, attrs, ...children) {
  const el = document.createElement(tag);
  applyAttributes(el, attrs);
  appendChildren(el, children);
  return el;
}

/** Same as h() for SVG elements (charts, icons). */
export function svg(tag, attrs, ...children) {
  const el = document.createElementNS(SVG_NS, tag);
  applyAttributes(el, attrs);
  appendChildren(el, children);
  return el;
}

/** Set a percentage width through the CSSOM (allowed by the CSP, unlike style="" attributes). */
export function setWidth(el, percent) {
  const p = Number.isFinite(percent) ? Math.max(0, Math.min(100, percent)) : 0;
  el.style.width = `${p.toFixed(2)}%`;
  return el;
}

export const $ = (selector, root = document) => root.querySelector(selector);
export const $$ = (selector, root = document) => Array.from(root.querySelectorAll(selector));

/** Call fn at most once every `ms` milliseconds (trailing call guaranteed). */
export function debounce(fn, ms) {
  let timer = null;
  return (...args) => {
    clearTimeout(timer);
    timer = setTimeout(() => fn(...args), ms);
  };
}

/** Run fn at most once per `ms`, the last call wins (used for bursts of live events). */
export function throttle(fn, ms) {
  let last = 0;
  let timer = null;
  return (...args) => {
    const wait = last + ms - Date.now();
    clearTimeout(timer);
    if (wait <= 0) {
      last = Date.now();
      fn(...args);
    } else {
      timer = setTimeout(() => {
        last = Date.now();
        fn(...args);
      }, wait);
    }
  };
}

/** Is the value a syntactically valid IPv4 / IPv6 address? (the server validates again) */
export function looksLikeIp(value) {
  const v = String(value || "").trim();
  if (/^(25[0-5]|2[0-4]\d|1?\d?\d)(\.(25[0-5]|2[0-4]\d|1?\d?\d)){3}$/.test(v)) return true;
  return v.includes(":") && /^[0-9a-fA-F:.]{2,45}$/.test(v);
}

// ---------------------------------------------------------------------- references (MITRE, CWE, OWASP)
/** https://attack.mitre.org/techniques/T1110/001/ for "T1110.001" (validated: no injection possible). */
export function mitreUrl(id) {
  const m = /^T(\d{4})(?:\.(\d{3}))?$/.exec(String(id || ""));
  if (!m) return null;
  return `https://attack.mitre.org/techniques/T${m[1]}/${m[2] ? `${m[2]}/` : ""}`;
}

/** https://cwe.mitre.org/data/definitions/89.html for "CWE-89". */
export function cweUrl(id) {
  const m = /^CWE-(\d{1,5})$/.exec(String(id || ""));
  return m ? `https://cwe.mitre.org/data/definitions/${m[1]}.html` : null;
}

/** https://owasp.org/Top10/A03_2021-Injection/ for "A03:2021-Injection". */
export function owaspUrl(id) {
  const m = /^A(\d{2}):(\d{4})-([A-Za-z ,-]{3,80})$/.exec(String(id || ""));
  if (!m) return null;
  return `https://owasp.org/Top10/A${m[1]}_${m[2]}-${m[3].trim().replace(/ /g, "_")}/`;
}
