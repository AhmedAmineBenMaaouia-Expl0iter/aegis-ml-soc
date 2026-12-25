/* AEGIS SOC - minimal SAFE Markdown renderer for the AI analyst's answers.
 *
 * Why not a Markdown library + HTML? The assistant's answers quote attacker payloads, and a model
 * can be manipulated (prompt injection) into writing HTML. A classic "markdown -> HTML string ->
 * page" pipeline would turn that into stored XSS in the SOC. This renderer never produces HTML
 * text: it reads the Markdown line by line and creates DOM nodes directly (via h()), every piece of
 * text being a Text node. Raw HTML in the answer is therefore displayed literally, never executed.
 *
 * Supported: headings, paragraphs (single line breaks kept), **bold**, *italic*, `inline code`,
 * fenced code blocks, bullet / numbered lists (nested), tables, block quotes, horizontal rules,
 * and links - only http(s) URLs, opened with rel="noopener noreferrer".
 * The scanners are linear (no backtracking regular expression on untrusted text: no ReDoS).
 */
import { h, httpUrl } from "./dom.js";

const MAX_INPUT = 200000;
const MAX_DEPTH = 4;
const LIST_RE = /^( *)([-*+]|\d{1,3}[.)]) +(.*)$/;
const FENCE_RE = /^ {0,3}(`{3,}|~{3,})/;
const HEADING_RE = /^ {0,3}(#{1,6}) +(.*)$/;
const HR_RE = /^ {0,3}([-*_])( *\1){2,} *$/;

/** Render Markdown text into a DocumentFragment of safe DOM nodes. */
export function renderMarkdown(source) {
  const text = String(source ?? "").slice(0, MAX_INPUT).replace(/\r\n?/g, "\n").replace(/\t/g, "    ");
  return renderBlocks(text.split("\n"), 0);
}

function renderBlocks(lines, depth) {
  const frag = document.createDocumentFragment();
  let i = 0;
  while (i < lines.length) {
    const line = lines[i];
    if (!line.trim()) {
      i += 1;
      continue;
    }
    // fenced code block ``` ... ```  (content shown verbatim)
    const fence = FENCE_RE.exec(line);
    if (fence) {
      const marker = fence[1];
      const body = [];
      i += 1;
      while (i < lines.length && !lines[i].trim().startsWith(marker)) {
        body.push(lines[i]);
        i += 1;
      }
      i += 1;                                         // closing fence (or end of text)
      frag.append(h("pre", null, h("code", null, body.join("\n"))));
      continue;
    }
    const heading = HEADING_RE.exec(line);
    if (heading) {
      const level = Math.min(6, heading[1].length + 2);   // # -> h3: answers stay below page titles
      frag.append(h(`h${level}`, null, inline(heading[2].replace(/ +#+ *$/, ""))));
      i += 1;
      continue;
    }
    if (HR_RE.test(line)) {
      frag.append(h("hr"));
      i += 1;
      continue;
    }
    if (isTableStart(lines, i)) {
      const [table, next] = parseTable(lines, i);
      frag.append(table);
      i = next;
      continue;
    }
    if (/^ {0,3}>/.test(line)) {
      const quoted = [];
      while (i < lines.length && /^ {0,3}>/.test(lines[i])) {
        quoted.push(lines[i].replace(/^ {0,3}> ?/, ""));
        i += 1;
      }
      frag.append(h("blockquote", null, depth < MAX_DEPTH ? renderBlocks(quoted, depth + 1) : quoted.join("\n")));
      continue;
    }
    if (LIST_RE.test(line)) {
      const [list, next] = parseList(lines, i, depth);
      frag.append(list);
      i = next;
      continue;
    }
    // paragraph: consecutive plain lines (line breaks kept, as in chat messages)
    const p = h("p");
    let first = true;
    while (i < lines.length && lines[i].trim() && !startsBlock(lines, i)) {
      if (!first) p.append(h("br"));
      p.append(...inline(lines[i].trim()));
      first = false;
      i += 1;
    }
    frag.append(p);
  }
  return frag;
}

function startsBlock(lines, i) {
  const line = lines[i];
  return FENCE_RE.test(line) || HEADING_RE.test(line) || HR_RE.test(line) || /^ {0,3}>/.test(line)
    || LIST_RE.test(line) || isTableStart(lines, i);
}

// ---------------------------------------------------------------------- lists
function parseList(lines, start, depth) {
  const first = LIST_RE.exec(lines[start]);
  const indent = first[1].length;
  const ordered = /\d/.test(first[2]);
  const list = h(ordered ? "ol" : "ul");
  if (ordered) {
    const n = parseInt(first[2], 10);
    if (n > 1) list.setAttribute("start", String(n));
  }
  let item = null;
  let i = start;
  while (i < lines.length) {
    const line = lines[i];
    if (!line.trim()) {                               // a blank line ends the list unless an item follows
      const next = i + 1 < lines.length ? LIST_RE.exec(lines[i + 1]) : null;
      if (next && next[1].length >= indent) {
        i += 1;
        continue;
      }
      break;
    }
    const m = LIST_RE.exec(line);
    if (m) {
      const ind = m[1].length;
      if (ind > indent && item && depth < MAX_DEPTH) {   // nested list
        const [sub, next] = parseList(lines, i, depth + 1);
        item.append(sub);
        i = next;
        continue;
      }
      if (ind < indent || (ind === indent && /\d/.test(m[2]) !== ordered)) break;
      item = h("li", null, inline(m[3]));
      list.append(item);
      i += 1;
      continue;
    }
    if (item && /^ +\S/.test(line) && !startsBlock(lines, i)) {   // continuation of the item
      item.append(h("br"), ...inline(line.trim()));
      i += 1;
      continue;
    }
    break;
  }
  return [list, i];
}

// ---------------------------------------------------------------------- tables
function splitRow(line) {
  let s = line.trim();
  if (s.startsWith("|")) s = s.slice(1);
  if (s.endsWith("|") && !s.endsWith("\\|")) s = s.slice(0, -1);
  const cells = [];
  let cur = "";
  for (let k = 0; k < s.length; k += 1) {
    if (s[k] === "\\" && s[k + 1] === "|") {
      cur += "|";
      k += 1;
    } else if (s[k] === "|") {
      cells.push(cur.trim());
      cur = "";
    } else {
      cur += s[k];
    }
  }
  cells.push(cur.trim());
  return cells;
}

function separatorAlignments(line) {
  if (!line.includes("-")) return null;
  const cells = splitRow(line);
  const out = [];
  for (const c of cells) {
    if (!/^:?-+:?$/.test(c)) return null;
    out.push(c.startsWith(":") && c.endsWith(":") ? "al-center" : c.endsWith(":") ? "al-right" : null);
  }
  return out;
}

function isTableStart(lines, i) {
  return lines[i].includes("|") && i + 1 < lines.length && separatorAlignments(lines[i + 1]) !== null;
}

function parseTable(lines, start) {
  const header = splitRow(lines[start]);
  const align = separatorAlignments(lines[start + 1]);
  const cols = header.length;
  const cell = (tag, text, k) => h(tag, { class: align[k] || null }, inline(text || ""));
  const thead = h("thead", null, h("tr", null, header.map((c, k) => cell("th", c, k))));
  const tbody = h("tbody");
  let i = start + 2;
  while (i < lines.length && lines[i].trim() && lines[i].includes("|")) {
    const row = splitRow(lines[i]);
    const tr = h("tr");
    for (let k = 0; k < cols; k += 1) tr.append(cell("td", row[k], k));
    tbody.append(tr);
    i += 1;
  }
  return [h("table", null, thead, tbody), i];
}

// ---------------------------------------------------------------------- inline elements
/**
 * Inline Markdown -> array of nodes.
 *
 * Searching a closing marker for every opening one would be quadratic on adversarial input
 * ("[[[[[...", "*a *b *c ..."). `find` therefore remembers, per marker, its last search: if it
 * started at `from0` and found `idx` (or nothing, idx = -1), any later search starting between
 * from0 and idx has the same answer. Searches only move right, so the whole scan stays linear.
 * `noLinks` is set inside a link label: no link inside a link (a bare URL used as its own label
 * would otherwise be detected again, nesting <a> elements).
 */
export function inline(text, depth = 0, noLinks = false) {
  const out = [];
  let buf = "";
  const flush = () => {
    if (buf) out.push(document.createTextNode(buf));
    buf = "";
  };
  const cache = new Map();
  const search = (key, from, scan) => {
    const c = cache.get(key);
    if (c && from >= c.from && (c.idx === -1 || from <= c.idx)) return c.idx;
    const idx = scan(from);
    cache.set(key, { from, idx });
    return idx;
  };
  const find = (marker, from) => search(marker, from, (f) => text.indexOf(marker, f));
  // a closing * or _ for italics: not preceded by a space; "_" not glued to a following letter (snake_case)
  const validCloser = (ch, k) => text[k - 1] !== " " && !(ch === "_" && /[A-Za-z0-9]/.test(text[k + 1] || ""));
  const findCloser = (ch, from) => search(`closer${ch}`, from, (f) => {
    let k = text.indexOf(ch, f);
    while (k !== -1 && !validCloser(ch, k)) k = text.indexOf(ch, k + 1);
    return k;
  });
  let i = 0;
  while (i < text.length) {
    const ch = text[i];
    if (ch === "\\" && i + 1 < text.length && "\\`*_[]()#+-.!|>~".includes(text[i + 1])) {
      buf += text[i + 1];                              // escaped punctuation
      i += 2;
      continue;
    }
    if (ch === "`") {                                  // inline code: `x` or ``x ` y``
      let n = 1;
      while (text[i + n] === "`") n += 1;
      const marker = "`".repeat(n);
      const end = find(marker, i + n);
      if (end !== -1) {
        flush();
        out.push(h("code", null, text.slice(i + n, end)));
        i = end + n;
        continue;
      }
      buf += marker;
      i += n;
      continue;
    }
    if ((ch === "*" || ch === "_") && depth < MAX_DEPTH) {
      const double = text[i + 1] === ch;
      const prev = text[i - 1];
      const intraWord = ch === "_" && prev !== undefined && /[A-Za-z0-9]/.test(prev);   // snake_case words
      if (double && !intraWord) {                      // **bold** / __bold__
        const end = find(ch + ch, i + 2);
        if (end > i + 2) {
          flush();
          out.push(h("strong", null, inline(text.slice(i + 2, end), depth + 1, noLinks)));
          i = end + 2;
          continue;
        }
      } else if (!double && !intraWord && text[i + 1] !== undefined && text[i + 1] !== " ") {   // *italic*
        const end = findCloser(ch, i + 1);
        if (end > i + 1) {
          flush();
          out.push(h("em", null, inline(text.slice(i + 1, end), depth + 1, noLinks)));
          i = end + 1;
          continue;
        }
      }
      buf += double ? ch + ch : ch;
      i += double ? 2 : 1;
      continue;
    }
    if (ch === "[" && !noLinks) {                      // [label](http://url)
      const close = find("]", i + 1);
      if (close !== -1 && text[close + 1] === "(") {
        const paren = find(")", close + 2);
        if (paren !== -1) {
          flush();
          out.push(link(text.slice(i + 1, close), text.slice(close + 2, paren).trim(), depth));
          i = paren + 1;
          continue;
        }
      }
      buf += ch;
      i += 1;
      continue;
    }
    if (!noLinks && (ch === "h" || ch === "H") && /^https?:\/\//i.test(text.slice(i, i + 8))
        && (i === 0 || /[\s(<[]/.test(text[i - 1]))) {   // bare URL
      let end = i;
      while (end < text.length && !/[\s<>"'`]/.test(text[end])) end += 1;
      while (end > i && /[.,;:!?)\]]/.test(text[end - 1])) end -= 1;
      const url = text.slice(i, end);
      flush();
      out.push(link(url, url, depth, true));
      i = end;
      continue;
    }
    buf += ch;
    i += 1;
  }
  flush();
  return out;
}

function link(label, url, depth, plainLabel = false) {
  const safe = httpUrl(url);
  if (!safe) {
    // javascript:, data:, relative paths ... are NOT turned into links: shown as plain text.
    return document.createTextNode(label === url ? label : `${label} (${url})`);
  }
  return h("a", { href: safe, target: "_blank", rel: "noopener noreferrer" },
    plainLabel || depth >= MAX_DEPTH ? label : inline(label, depth + 1, true));
}
