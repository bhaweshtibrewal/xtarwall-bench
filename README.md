# Xtarwall — public sample benchmark

Check our method yourself, in one command:

```bash
node bench.mjs
```

(Node 18+. No dependencies, no network — it runs a deliberately-vulnerable demo app on your own
machine's loopback and attacks it.)

You'll see five textbook web attacks **proven** — each one actually broke the target — and each one
**not** firing against the fixed (`/safe`) version of the same endpoint:

```
  OK  IDOR          CWE-639/idor                       proven
  OK  SQLI          CWE-89/sql-injection               proven
  OK  PRICE         business-logic/price-tampering     proven
  OK  MASSASSIGN    CWE-915/mass-assignment            proven
  OK  MISSINGAUTH   CWE-306/missing-authentication     proven
  proven 5/5   false positives 0
```

## What this is (and isn't)

- **It's a sample.** Five well-known flaws, so you can see the approach is real: we only ever call a
  flaw *proven* when a proof-of-concept actually broke the target, and never on the fixed version.
  That's the **"no exploit, no alert"** rule — **zero false positives**.
- **The full suite is private.** Xtarwall proves **200 attack types** · **201 scripted exploits** (0 false alarms) and **713**
  filter-bypass variants across a much larger, money-logic-focused catalogue. Those exploits are not
  published. This demo exposes nothing beyond five textbook examples.

Full numbers and the product: **xtarwall.com**.
