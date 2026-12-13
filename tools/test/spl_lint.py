#!/usr/bin/env python3
"""Lint every packaged Splunk SPL query: balanced quotes, parentheses and brackets, and known commands.
No offline SPL parser exists, so this catches structure mistakes only.
Usage: python tools/test/spl_lint.py [tools/test/out]"""
import json, pathlib, re, sys

KNOWN = set("search where stats eval table rex bin bucket sort dedup rename fields head tail eventstats streamstats lookup "
            "inputlookup tstats transaction spath mvexpand fillnull join append top rare timechart chart makemv sistats "
            "convert iplocation regex".split())
out = pathlib.Path(sys.argv[1] if len(sys.argv) > 1 else pathlib.Path(__file__).parent / "out")
rules = json.loads((out / "rules.json").read_text(encoding="utf-8"))
bad = 0
for r in rules:
    s = re.sub(r'"(?:[^"\\]|\\.)*"', '""', r["spl"])
    errs = []
    if s.count('"') % 2: errs.append("unbalanced quotes")
    if s.count("(") != s.count(")"): errs.append("unbalanced parentheses")
    if s.count("[") != s.count("]"): errs.append("unbalanced brackets")
    errs += ["unknown command " + c for c in re.findall(r"\|\s*([a-z_]+)", s) if c not in KNOWN]
    if errs:
        bad += 1
        print(r["id"], errs, r["spl"][:150])
print("SPL checked", len(rules), "problems", bad)
sys.exit(1 if bad else 0)
