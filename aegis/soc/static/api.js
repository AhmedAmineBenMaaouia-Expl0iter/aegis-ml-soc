/* AEGIS SOC - REST client and live event stream.
 *
 * Every request carries "X-AEGIS-Request: 1". The server refuses state-changing requests (POST,
 * DELETE) without it: a malicious web site cannot add a custom header to a cross-site request
 * without a CORS pre-flight, which the SOC never approves -> CSRF protection (see server.py).
 */

export class ApiError extends Error {
  constructor(message, status, data) {
    super(message);
    this.name = "ApiError";
    this.status = status;          // 0 = network error (server down)
    this.data = data;
  }
}

/** JSON request to the SOC API. `body` (object) is sent as JSON. Throws ApiError on HTTP errors. */
export async function api(path, { method = "GET", body, signal } = {}) {
  const headers = { Accept: "application/json", "X-AEGIS-Request": "1" };
  const init = { method, headers, credentials: "same-origin", cache: "no-store", redirect: "error", signal };
  if (body !== undefined) {
    headers["Content-Type"] = "application/json";
    init.body = JSON.stringify(body);
  }
  let resp;
  try {
    resp = await fetch(path, init);
  } catch (err) {
    if (err && err.name === "AbortError") throw err;
    throw new ApiError("network error: the SOC server does not answer", 0, null);
  }
  const type = resp.headers.get("Content-Type") || "";
  let data = null;
  if (type.includes("application/json")) {
    try {
      data = await resp.json();
    } catch (_err) {
      data = null;
    }
  } else {
    data = { text: await resp.text() };
  }
  if (!resp.ok) throw new ApiError((data && data.error) || `HTTP ${resp.status}`, resp.status, data);
  return data;
}

/** Plain-text file from the server (Markdown reports under /reports). */
export async function fetchText(path) {
  const resp = await fetch(path, { headers: { "X-AEGIS-Request": "1" }, credentials: "same-origin", cache: "no-store" });
  if (!resp.ok) throw new ApiError(`HTTP ${resp.status}`, resp.status, null);
  return resp.text();
}

/**
 * Live updates: Server-Sent Events from /api/stream (one long HTTP response the server writes
 * "event: alert / data: {...}" blocks into). EventSource reconnects by itself after a network
 * blip; when the stream keeps failing (proxy, old browser, server restarting) we fall back to
 * polling every 5 s and try the stream again every 30 s.
 */
export class LiveStream {
  constructor({ onMessage, onPoll, onState, types }) {
    this.onMessage = onMessage;
    this.onPoll = onPoll;
    this.onState = onState;
    this.types = types;
    this.es = null;
    this.failures = 0;
    this.pollTimer = null;
    this.retryTimer = null;
  }

  start() {
    if (typeof EventSource === "undefined") {
      this.startPolling();
      return;
    }
    this.connect();
  }

  connect() {
    clearTimeout(this.retryTimer);
    this.onState("connecting");
    const es = new EventSource("/api/stream");
    this.es = es;
    es.addEventListener("open", () => {
      this.failures = 0;
      this.stopPolling();
      this.onState("live");
    });
    for (const type of this.types) {
      es.addEventListener(type, (ev) => {
        let msg;
        try {
          msg = JSON.parse(ev.data);                 // data is JSON: parsed, never evaluated
        } catch (_err) {
          return;
        }
        if (msg && typeof msg === "object") this.onMessage(msg);
      });
    }
    es.addEventListener("error", () => {
      this.failures += 1;
      if (es.readyState === EventSource.CLOSED || this.failures >= 3) {
        es.close();
        if (this.es === es) this.es = null;
        this.startPolling();
        this.retryTimer = setTimeout(() => this.connect(), 30000);
      } else {
        this.onState("connecting");
      }
    });
  }

  startPolling() {
    this.onState("polling");
    if (!this.pollTimer) {
      this.pollTimer = setInterval(() => this.onPoll(), 5000);
      this.onPoll();
    }
  }

  stopPolling() {
    clearInterval(this.pollTimer);
    this.pollTimer = null;
  }
}
