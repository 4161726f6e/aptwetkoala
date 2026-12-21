#!/usr/bin/env python3
"""Execute every WetKoala Sigma rule against its own sample events.

For each rule: the events labelled wk_expect=fire must match and the
events labelled wk_expect=quiet must not. Rules are converted to SQL with
pySigma's SQLite backend and run on an in-memory SQLite table, so this
tests the real rule logic, not just its syntax. For correlation rules the
base rule runs in SQL and the event_count threshold is checked here
(matches per group-by value inside the timespan).

Evasion variants (wk_expect=variant) are other forms of the same attack. They
may or may not match; each carries the expected result in
wk_packaged_catches, and a rule edit that changes it fails here so the change
in robustness is reviewed. Hardened rules (r["hard"]) must also fire on every
fire event, stay quiet on every near miss and match wk_hardened_catches. A
robustness table is printed at the end.

Usage: python tools/test/sigma_events.py tools/test/out
"""
import json, re, sqlite3, sys, pathlib
from datetime import datetime
import yaml
from sigma.collection import SigmaCollection
from sigma.backends.sqlite import sqliteBackend

out = pathlib.Path(sys.argv[1] if len(sys.argv) > 1 else "tools/test/out")
rules = json.loads((out / "rules.json").read_text())
backend = sqliteBackend()

def regexp(pattern, value):
    return value is not None and re.search(pattern, str(value)) is not None

def table_for(events):
    db = sqlite3.connect(":memory:")
    db.create_function("REGEXP", 2, regexp)
    cols = sorted({k for e in events for k in e})
    db.execute("CREATE TABLE logs (" + ", ".join(f'"{c}"' for c in cols) + ", _i INTEGER)")
    for i, e in enumerate(events):
        db.execute("INSERT INTO logs (" + ", ".join(f'"{c}"' for c in e) + ", _i) VALUES (" + ", ".join("?" * (len(e) + 1)) + ")",
                   [*e.values(), i])
    return db

def span_seconds(s):
    n, u = int(s[:-1]), s[-1]
    return n * {"s": 1, "m": 60, "h": 3600, "d": 86400}[u]

def run(sigma, db):
    sql = backend.convert(SigmaCollection.from_yaml(sigma))[0].replace("SELECT * FROM logs", "SELECT _i FROM logs", 1)
    return {row[0] for row in db.execute(sql)}

def check_variants(rid, label, hit, events, key):
    """Compare each variant's result with its expected value; return (caught, tested)."""
    var = [(i, e) for i, e in enumerate(events) if e["wk_expect"] == "variant"]
    for i, e in var:
        if e.get(key) is not (i in hit):
            failures.append((rid, f"{label}: variant {e['wk_variant']} ({e['wk_variant_why']}) expected {key}={e.get(key)}, got {i in hit}"))
    return sum(i in hit for i, _ in var), len(var)

failures, checked, robust_rows = [], 0, []
for r in rules:
    rid, events = r["id"], r["events"]
    if not events:
        failures.append((rid, "no sample events")); continue
    try:
        queries = backend.convert(SigmaCollection.from_yaml(r["sigma"]))
    except Exception as e:
        failures.append((rid, f"could not convert: {e}")); continue
    db = table_for(events)
    sql = queries[0].replace("SELECT * FROM logs", "SELECT _i FROM logs", 1)
    try:
        hit = {row[0] for row in db.execute(sql)}
    except Exception as e:
        failures.append((rid, f"SQL error: {e} :: {sql[:200]}")); continue
    fire = {i for i, e in enumerate(events) if e["wk_expect"] == "fire"}
    quiet = {i for i, e in enumerate(events) if e["wk_expect"] == "quiet"}
    if fire - hit:
        failures.append((rid, f"{len(fire - hit)} event(s) that should fire did not match"))
    if quiet & hit:
        failures.append((rid, f"{len(quiet & hit)} near-miss event(s) matched"))
    if any(e["wk_expect"] == "variant" for e in events):
        c, n = check_variants(rid, "packaged", hit, events, "wk_packaged_catches")
        row = [rid, c, n, None]
        if r.get("hard"):
            try:
                hh = run(r["hard"], db)
            except Exception as e:
                failures.append((rid, f"hardened rule could not run: {e}")); hh = None
            if hh is not None:
                if fire - hh:
                    failures.append((rid, f"hardened: {len(fire - hh)} event(s) that should fire did not match"))
                if quiet & hh:
                    failures.append((rid, f"hardened: {len(quiet & hh)} near-miss event(s) matched"))
                row[3] = check_variants(rid, "hardened", hh, events, "wk_hardened_catches")[0]
        robust_rows.append(row)
    if r.get("corr"):
        c = yaml.safe_load(r["corr"])["correlation"]
        g, span, need = c["group-by"][0], span_seconds(c["timespan"]), c["condition"]["gte"]
        best = 0
        groups = {}
        for i in sorted(hit):
            groups.setdefault(events[i].get(g), []).append(datetime.fromisoformat(events[i]["@timestamp"].replace("Z", "+00:00")).timestamp())
        for ts in groups.values():
            ts.sort(); j = 0
            for k in range(len(ts)):
                while ts[k] - ts[j] > span: j += 1
                best = max(best, k - j + 1)
        if best < need:
            failures.append((rid, f"correlation needs {need} in {c['timespan']} by {g}, sample burst gives {best}"))
    checked += 1

print(f"Sigma rules executed against sample events: {checked}/{len(rules)}, failures: {len(failures)}")
if robust_rows:
    print("Evasion variants (packaged rule; hardened rule where there is one):")
    for rid, c, n, h in robust_rows:
        print(f"  {rid:10} catches {c} of {n}" + (f"   hardened {h} of {n}" if h is not None else ""))
    print(f"  total      catches {sum(x[1] for x in robust_rows)} of {sum(x[2] for x in robust_rows)} over {len(robust_rows)} rules")
for f in failures:
    print("  FAIL", *f)
sys.exit(1 if failures else 0)
