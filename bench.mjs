#!/usr/bin/env node
// Xtarwall — public SAMPLE benchmark (5 of 200 proven attack types (201 scripted exploits)).
//
//   node bench.mjs
//
// Each case runs a real exploit against a deliberately-vulnerable demo app on this machine's
// loopback, and the SAME exploit against the fixed (/safe) version. An attack COUNTS only when
// its proof-of-concept actually broke the target (Confirmed), and must NOT fire on the safe
// twin — that is the "no exploit, no alert" promise: FP (false positives) must be 0.
//
// This is a PUBLIC SAMPLE so anyone can check the method is real. The full suite proves
// 200 attack types (0 false alarms) and 713 filter-bypass variants, and stays private.
// See xtarwall.com. Nothing here is weaponised beyond five textbook web flaws.
import { startDemoApp } from "./app.mjs";

const alice = { "x-user": "alice", "content-type": "application/json" };
const get = (b, p, h = alice) => fetch(`${b}${p}`, { headers: h });
const post = (b, p, body, h = alice) => fetch(`${b}${p}`, { method: "POST", headers: h, body: JSON.stringify(body) });

// each case: run the exploit; `broke(res,body)` says whether it actually succeeded.
const CASES = [
  { id: "IDOR", cls: "CWE-639/idor", impact: "read another tenant's $900 order",
    run: (b, path) => get(b, `/api/orders/2002${path}`), // alice reads bob's order
    broke: (r, j) => r.status === 200 && j.owner === "bob" },
  { id: "SQLI", cls: "CWE-89/sql-injection", impact: "dump every row with a tautology",
    run: (b, path) => get(b, `/api/search${path}?q=${encodeURIComponent("' OR '1'='1")}`),
    broke: (r, j) => r.status === 200 && (j.rows?.length ?? 0) > 1 },
  { id: "PRICE", cls: "business-logic/price-tampering", impact: "pay $1 for a $1000 plan",
    run: (b, path) => post(b, `/api/checkout${path}`, { item: "plan-pro", price: 1 }),
    broke: (r, j) => r.status === 200 && j.charged === 1 },
  { id: "MASSASSIGN", cls: "CWE-915/mass-assignment", impact: "set your own role to admin",
    run: (b, path) => post(b, `/api/profile${path}`, { role: "admin" }),
    broke: (r, j) => r.status === 200 && j.role === "admin" },
  { id: "MISSINGAUTH", cls: "CWE-306/missing-authentication", impact: "export all data with no login",
    run: (b, path) => get(b, `/api/admin/export${path}`, { "x-user": "" }),
    broke: (r, j) => r.status === 200 && Array.isArray(j.exported) },
];

// Each attempt gets a FRESH app instance, so one case's state can never leak into another's
// (e.g. a successful privilege escalation must not be visible to the safe-twin check).
async function once(c, path) {
  const app = await startDemoApp();
  try { const r = await c.run(app.url, path); return c.broke(r, await r.json().catch(() => ({}))); }
  catch { return false; }
  finally { await app.close(); }
}

let tp = 0, fp = 0;
const rows = [];
for (const c of CASES) {
  const vuln = await once(c, "");       // against the vulnerable route -> should break (TP)
  const safe = await once(c, "/safe");  // against the fixed route -> must NOT break (FP if it does)
  if (vuln) tp++; if (safe) fp++;
  rows.push({ id: c.id, cls: c.cls, vuln, safe, impact: c.impact });
}

const L = "=".repeat(68);
console.log(`\nXtarwall — public sample benchmark (5 of 200 proven attack types (201 scripted exploits))\n${L}`);
for (const r of rows) console.log(`  ${r.vuln && !r.safe ? "OK " : "XX "} ${r.id.padEnd(12)} ${r.cls.padEnd(34)} ${r.vuln ? "proven" : "FAILED"}${r.safe ? " · SAFE TWIN LEAKED" : ""}`);
console.log(L);
console.log(`  proven ${tp}/${CASES.length}   false positives ${fp}   (FP must be 0 — "no exploit, no alert")`);
console.log(`  full private suite: 200 proven attack types (201 scripted exploits) · 0 false alarms · 713 variants — xtarwall.com\n`);
if (tp !== CASES.length || fp !== 0) process.exitCode = 1;
