#!/usr/bin/env python3
"""Run `sigma check` (pySigma / sigma-cli) on every packaged rule, correlation and hardened rule in out/rules.json.

Usage: python tools/test/sigma_check.py [tools/test/out]
  ATTACK_STIX=/path/enterprise-attack.json  use a local ATT&CK STIX bundle instead of downloading it
  WK_NO_D3FEND=1                            skip the D3FEND download (offline sandboxes)
"""
import json, os, pathlib, sys, tempfile

out = pathlib.Path(sys.argv[1] if len(sys.argv) > 1 else pathlib.Path(__file__).parent / "out")
rules = json.loads((out / "rules.json").read_text(encoding="utf-8"))
import re
pack = pathlib.Path(tempfile.mkdtemp())
n_corr = 0
n_hard = 0
for r in rules:
    name = re.search(r"^name: (\S+)", r["sigma"], re.M).group(1)
    (pack / f"{name}.yml").write_text(r["sigma"] + "\n", encoding="utf-8")
    if r.get("corr"):
        n_corr += 1
        (pack / f"{name}_correlation.yml").write_text(r["corr"] + "\n", encoding="utf-8")
    if r.get("hard"):
        n_hard += 1
        (pack / f"{name}_hard.yml").write_text(r["hard"] + "\n", encoding="utf-8")
print(f"checking {len(rules)} rules, {n_corr} correlations and {n_hard} hardened rules, one file each")

if os.environ.get("ATTACK_STIX"):
    import sigma.data.mitre_attack as attack
    attack._custom_url = os.environ["ATTACK_STIX"]
if os.environ.get("WK_NO_D3FEND"):
    import sigma.data.mitre_d3fend as d3f
    d3f._get_cached_data = lambda: {k: {} for k in ["mitre_d3fend_version", "mitre_d3fend_tactics", "mitre_d3fend_techniques", "mitre_d3fend_artifacts"]}

# every rule (and correlation) must also convert to Splunk SPL
from sigma.collection import SigmaCollection
from sigma.backends.splunk import SplunkBackend
col = SigmaCollection.load_ruleset([str(pack)])
spl = SplunkBackend().convert(col)
print(f"converted to Splunk: {len(spl)} queries")
if len(spl) < len(rules) + n_hard:
    sys.exit("some rules did not convert to Splunk")

from sigma.cli.main import main
sys.argv = ["sigma", "check", "--fail-on-error", "--fail-on-issues", str(pack)]
main()
