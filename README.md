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
- **Detection lab:** 57 packaged detections in Sigma, KQL and Splunk SPL, with synthetic events to test against. Threshold detections ship as Sigma correlation rules.
- **Exports:**
  - Sigma rule pack
  - Detection-engineering worksheet
  - Tabletop exercise (Markdown)
  - ATT&CK Navigator layers for each domain (Navigator 5.3.2, layer format 4.5, scored by visibility)
  - Atomic Red Team plan, which only references tests that exist
  - Caldera adversary and ability files (inert stubs)
  - JSON dossier
  - TTP and IOC CSVs
- **Share link:** every setting, including the seed, is in the URL, so a link reopens the same scenario.
- An interactive **"identify the technique from its telemetry"** challenge.

## How the detections are checked

Every packaged rule is validated before release:

- Sigma: `sigma check` (pySigma 2.x) with zero issues, and conversion to Splunk.
- KQL: the Kusto language parser, with zero errors.
- SPL: a syntax lint.
- Technique and mitigation IDs: checked against the ATT&CK v20.1 STIX bundles.

The rules are training material. Tune them before you use them in production.

## Reproducibility

Every dossier is driven by a seeded PRNG. Leave **Scenario Seed** blank for a new random actor, or use **Copy share link** to reproduce the exact scenario later or share it with a class or team.

## Disclaimer

All actors, tools, and indicators are computer-generated fiction (`TLP:AMBER+STRICT`, synthetic training data only). IOCs use RFC 5737 and RFC 3849 documentation ranges, reserved ASNs, 555-01xx phone numbers and reserved TLDs (`.example`, `.test`, `.invalid`) and will never resolve to live infrastructure. ATT&CK® technique IDs are real, referenced for interoperability with real detection tooling. Coverage percentages are planning estimates based on typical telemetry at each maturity level, not measurements of any real environment.

## Usage

This is a single self-contained `apt-emulation-console.html` file — no build step, no backend, no external calls other than Google Fonts. Open it directly in a browser, or serve it as a static file.

## License

MIT
