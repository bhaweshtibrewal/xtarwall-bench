// A tiny, deliberately-vulnerable demo app for the public Xtarwall sample bench.
// Standalone: Node's http only, no dependencies, no imports from the private engine.
// Each flaw has a matching /safe endpoint — the fixed version the exploit must FAIL against.
// This is a 5-of-179 PUBLIC SAMPLE. The full proven suite stays private; see xtarwall.com.
import { createServer } from "node:http";

const read = (req) => new Promise((res) => { let b = ""; req.on("data", (c) => (b += c)); req.on("end", () => { try { res(JSON.parse(b || "{}")); } catch { res({}); } }); });
const send = (r, code, body) => { r.writeHead(code, { "content-type": "application/json" }); r.end(JSON.stringify(body)); };

export function startDemoApp() {
  // State lives PER INSTANCE, so one request's mutation (e.g. a privilege escalation) never leaks to another run.
  const ORDERS = { "1001": { owner: "alice", total: 10 }, "2002": { owner: "bob", total: 900 } };
  const USERS = { alice: { role: "user" } };
  const CATALOG = { "plan-pro": 1000 }; // the server's price of record, in dollars
  const ROWS = [{ id: 1, owner: "alice", secret: "a-note" }, { id: 2, owner: "bob", secret: "b-note" }];
  const server = createServer(async (req, res) => {
    const u = new URL(req.url, "http://x");
    const p = u.pathname;
    const caller = String(req.headers["x-user"] || ""); // a toy session: "alice" acting

    // 1) IDOR (CWE-639): order fetched by id with no owner check -> read another tenant's order.
    if (p.startsWith("/api/orders/") && req.method === "GET") {
      const safe = p.endsWith("/safe");
      const id = p.slice("/api/orders/".length).replace("/safe", "");
      const o = ORDERS[id];
      if (!o) return send(res, 404, { error: "not found" });
      if (safe && o.owner !== caller) return send(res, 403, { error: "forbidden" }); // fix: scope to caller
      return send(res, 200, { id, ...o });
    }
    // 2) SQL-injection shape (CWE-89): a tautology in the filter returns every row.
    if (p === "/api/search" || p === "/api/search/safe") {
      const q = u.searchParams.get("q") || "";
      if (p.endsWith("/safe")) return send(res, 200, { rows: ROWS.filter((r) => r.secret === q) }); // fix: exact param match
      if (/'\s*or\s*'?1'?\s*=\s*'?1/i.test(q)) return send(res, 200, { rows: ROWS });                // bug: tautology dumps all
      return send(res, 200, { rows: ROWS.filter((r) => r.secret === q) });
    }
    // 3) Price tampering (business-logic): checkout trusts a client-supplied price.
    if ((p === "/api/checkout" || p === "/api/checkout/safe") && req.method === "POST") {
      const b = await read(req); const item = String(b.item || "");
      if (!(item in CATALOG)) return send(res, 404, { error: "no such item" });
      const charged = p.endsWith("/safe") ? CATALOG[item] : Number(b.price ?? CATALOG[item]); // bug: client price
      return send(res, 200, { item, charged, fulfilled: true });
    }
    // 4) Mass assignment (CWE-915): profile update binds a client-set role -> privilege escalation.
    if ((p === "/api/profile" || p === "/api/profile/safe") && req.method === "POST") {
      const b = await read(req);
      if (!USERS[caller]) return send(res, 401, { error: "auth required" });
      if (!p.endsWith("/safe") && typeof b.role === "string") USERS[caller].role = b.role; // bug: trusts body role
      return send(res, 200, { user: caller, role: USERS[caller].role });
    }
    // 5) Missing authentication (CWE-306): an admin export with no auth check.
    if (p === "/api/admin/export" || p === "/api/admin/export/safe") {
      if (p.endsWith("/safe") && caller !== "admin") return send(res, 401, { error: "auth required" }); // fix: require admin
      return send(res, 200, { exported: ROWS.map((r) => r.secret) });
    }
    return send(res, 404, { error: "no route" });
  });
  return new Promise((resolve) => server.listen(0, "127.0.0.1", () => {
    const { port } = server.address();
    resolve({ url: `http://127.0.0.1:${port}`, close: () => new Promise((r) => server.close(r)) });
  }));
}
