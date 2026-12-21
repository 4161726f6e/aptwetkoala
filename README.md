# WETKOALA — Adversary Emulation Console

A synthetic APT / adversary-profile generator for purple-team planning, detection engineering, and tabletop exercises.

**Live site:** https://aptwetkoala.com

## What it does

WETKOALA generates fully **fictional** threat-actor dossiers on demand. Nothing it produces refers to a real intrusion set. It is a scenario generator for building and testing detections, and for running exercises, against realistic but invented adversary behavior.

You choose five things, or leave any of them on Auto:

- **Target industry:** 17 profiles, including healthcare, finance, energy, water, manufacturing, government, defense, education, retail, technology, telecom, transportation, legal, pharma, media and managed service providers. Each one has its own crown jewels, environment and likely campaign patterns.
- **Campaign pattern:** 14 patterns drawn from how intrusions happen today. Examples include identity-provider takeover, edge-device exploitation, infostealer-to-SaaS theft, ESXi ransomware, adversary-in-the-middle BEC, software supply chain, OT pre-positioning, MSP/RMM abuse, insider "IT worker" schemes, pseudo-ransomware wipers, hacktivist OT tampering, cloud key abuse, mobile targeting and classic spearphishing.
- **Motivation, sophistication and region.**
- **Defender maturity:** five levels, L1 to L5, mapped to NIST CSF 2.0 tiers and SOC-CMM style levels. Changing maturity rescores the same actor and does not regenerate it.

Each dossier includes:

- An **ATT&CK v20 kill chain** in the order a real campaign runs, across Enterprise, ICS and Mobile. It uses the v20 tactic model (Stealth, Defense Impairment) and no revoked technique IDs.
- **Visibility estimates** for each step and for the whole campaign at your maturity level. There is a ladder from L1 to L5 and a ranked list of the telemetry sources that would close the most gaps.
- **Tabletop exercise:** a timeline with NIST CSF 2.0 functions, what defenders would actually see, industry-specific injects, discussion questions, and the regulatory notification clocks that commonly apply to the sector. The clocks are summaries, not legal advice.
- **Detection lab:** 57 packaged detections in Sigma, KQL and Splunk SPL. Threshold detections ship as Sigma correlation rules.
- **Rule robustness:** six of the packaged rules also come with evasion variants, other forms of the same attack such as a renamed binary or another tool with the same effect. The Detection Lab shows how many of those forms each Sigma rule still catches against the scenario's actor ("1/6 forms"), which forms it misses and what would fix each one, and a hardened version for two of them.
- **Sample logs:** structured events for every packaged rule, as NDJSON. Events marked `wk_expect: fire` should match the rule and `wk_expect: quiet` are near misses that should not. Rules with evasion variants also have `wk_expect: variant` events, which may or may not match: `wk_packaged_catches` says whether the packaged rule catches each one. Every Sigma rule is run against its own events before each release.
- **Your environment:** replace the maturity estimate with what you actually run. Set each telemetry source to not collected, collected or alerting, or import an ATT&CK Navigator layer of your detection coverage. Every score then follows your settings and says where it came from, and the card lists the scenario's blind spots with what would close each one.
- **Exercise scorecard:** record each plan step as it runs. Red sets what ran and when, blue sets what they saw and when, and time to detect is worked out. Exports an after-action report, an observed-results Navigator layer and a results CSV, and red and blue files merge without losing either side.
- **Exports:**
  - Sigma rule pack
  - Detection-engineering worksheet
  - Tabletop exercise (Markdown)
  - ATT&CK Navigator layers for each domain (Navigator 5.3.2, layer format 4.5, scored by visibility)
  - Atomic Red Team plan, which only references tests that exist
  - Caldera adversary and ability files (inert stubs)
  - JSON dossier
  - TTP and IOC CSVs
  - Sample logs (NDJSON)
  - After-action report, observed-results layer and results CSV from the scorecard
- **Share link:** every setting, including the seed, is in the URL, so a link reopens the same scenario.
- An interactive **"identify the technique from its telemetry"** challenge.

## Evasion variants and rule robustness

A packaged rule that only catches the textbook form of an attack scores the same as one that catches every form. Evasion variants measure the difference. `src/08b_variants.js` lists, for six rules, other forms of the same attack as fake log events. Each has a class (renamed binary, another folder, switch shorthand, inserted characters, other whitespace, equivalent syntax, other arguments, another tool, wrapper, another parent, or hiding in a filtered place), a minimum actor sophistication (2 to 5), a public source, and whether the packaged Sigma rule catches it.

| Rule | Behaviour | Forms caught today | Hardened rule |
|---|---|---|---|
| T1087.002 | AD discovery with AdFind or net | 1 of 7 | |
| T1219 | Remote access tools | 1 of 6 | 5 of 6 |
| T1560.001 | Password-protected archives | 2 of 5 | |
| T1003.001 | LSASS memory access | 2 of 6 | 6 of 6 |
| T1490 | Deleting backups and shadow copies | 3 of 6 | |
| T1505.003 | Web shell child processes | 2 of 5 | |

Together these rules catch 11 of 35 forms, and 11 of the 19 forms a sophistication 2 actor would use. A scenario's score only counts the forms its actor would use. The hardened rules are shown in the Detection Lab beside the packaged rule and are not in the Sigma rule pack; the LSASS one also alerts on EDR, backup and crash-dump processes, so tune it before use.

Limits: the count covers the forms WetKoala tests, not every way round a rule. The variants have not yet been replayed on a Windows lab host. Only the Sigma rules are executed, so KQL and SPL may catch different forms. Coverage percentages do not use the score yet.

## Using WetKoala for red, blue and purple exercises

1. **Set up your environment.** In **Your Environment**, choose *Use my telemetry* and set each source the scenario relies on, or import a Navigator layer exported from your SIEM content, DeTT&CT or a vendor. The blind-spot list shows what this actor would get past you.
2. **Prepare blue.** Download the **Sigma Rule Pack** and **Sample Logs (NDJSON)**. Load the logs into a test index (Splunk: upload with sourcetype `_json`; other SIEMs: a custom table with field mapping) and confirm each rule fires on the `fire` events and stays quiet on the `quiet` ones.
3. **Prepare red.** Use the **Atomic Test Plan** or the **Caldera** export, in an isolated, authorized lab.
4. **Run it.** Work down the **Emulation Plan** and record each step in the **Exercise Scorecard** (the *now* buttons stamp the time). Red and blue can each keep their own copy and merge the JSON files afterwards.
5. **Debrief.** Download the **After-action report** (detection rate by tactic, mean and worst time to detect, expected vs observed, and the fix for each gap) and compare the **observed-results layer** with your coverage layer in Navigator.

Coverage settings and exercise results stay in your browser (localStorage) and are never uploaded. Share links leave your telemetry out unless you tick *Include my telemetry in share links*; imported layers are never put in a link. *Forget my coverage* and *Clear results* remove them.

The results CSV uses columns modelled on purple-team trackers such as VECTR. Check the mapping against your tracker's import before relying on it.

## How the detections are checked

Every packaged rule is validated before release, with the scripts in `tools/test`:

- Sigma: `sigma check` (pySigma 2.x) with zero issues, and conversion to Splunk.
- Sigma against data: each rule is converted to SQL and run against its own sample events. Every `fire` event must match, no `quiet` event may match, and correlation thresholds must be reached.
- Evasion variants: every variant is run the same way and must give the result recorded in `src/08b_variants.js`, so a rule edit that changes robustness shows up for review. Hardened rules must also fire on every `fire` event and stay quiet on every near miss.
- KQL: the Kusto language parser, with zero errors.
- SPL: a syntax lint.
- Technique and mitigation IDs: checked against the ATT&CK v20.1 STIX bundles.
- The page itself: every industry, campaign pattern and three seeds are generated in jsdom, every export is run, and the text is checked for errors and doubled words. The v3 checks cover coverage settings, hostile layer files, share links, scorecard maths, merging and sample logs, and the v4 checks cover the variant data, the robustness score and how the page shows it.

The rules are training material. Tune them before you use them in production.

## Building and testing

The page is still one self-contained HTML file. Its script is assembled from `src/*.js`:

```
python3 tools/build.py            # rebuild apt-emulation-console.html from src/
python3 tools/build.py --check    # fail if the page is out of date

cd tools/test && npm install && cd ../..
python3 -m pip install -r tools/test/requirements.txt
node tools/test/run.js                  # page checks; writes tools/test/out/rules.json
python3 tools/test/sigma_check.py       # sigma check + Splunk conversion
python3 tools/test/sigma_events.py      # run each Sigma rule against its sample events
node tools/test/kql_check.js
python3 tools/test/spl_lint.py
```

`sigma_check.py` downloads the ATT&CK data unless `ATTACK_STIX` points at a local `enterprise-attack.json`; set `WK_NO_D3FEND=1` to skip the D3FEND download offline.

## Reproducibility

Every dossier is driven by a seeded PRNG. Leave **Scenario Seed** blank for a new random actor, or use **Copy share link** to reproduce the exact scenario later or share it with a class or team.

## Disclaimer

All actors, tools, and indicators are computer-generated fiction (`TLP:AMBER+STRICT`, synthetic training data only). IOCs use RFC 5737 and RFC 3849 documentation ranges, reserved ASNs, 555-01xx phone numbers and reserved TLDs (`.example`, `.test`, `.invalid`) and will never resolve to live infrastructure. ATT&CK® technique IDs are real, referenced for interoperability with real detection tooling. Coverage percentages are planning estimates based on typical telemetry at each maturity level, or on the settings you enter, not measurements of any real environment.

## Usage

The site is a single self-contained `apt-emulation-console.html` file, with no backend and no external calls other than Google Fonts. Open it directly in a browser, or serve it as a static file. Edit `src/` and rebuild, rather than editing the page's script by hand.

## License

MIT
