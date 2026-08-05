# WETKOALA â Adversary Emulation Console

A synthetic APT / adversary-profile generator for purple-team planning, detection engineering, and tabletop exercises.

**Live site:** https://aptwetkoala.com

## What it does

WETKOALA generates fully **fictional** threat-actor dossiers on demand: codename, motivation, sophistication tier, targeted sectors/regions, an ATT&CK-mapped kill-chain, a custom tool arsenal, and defanged IOCs. Nothing produced by this tool refers to a real intrusion set â it's a scenario generator for building and testing detections against realistic-but-invented adversary behavior.

Each dossier also ships with a full detection-engineering workbench:

- **MITRE ATT&CKÂ® mapped kill chain** with an ordered emulation plan
- **Sigma rules**, **KQL**, and **Splunk SPL** for techniques with packaged detections
- **Synthetic telemetry samples** so you can validate a rule actually fires
- **ATT&CK Navigator layer**, **Atomic Red Team test plan**, and **Caldera profile (YAML)** exports
- **Detection coverage estimate** and a **Pyramid of Pain** breakdown
- An interactive **"identify the technique from its telemetry"** challenge

## Reproducibility

Every dossier is driven by a seeded PRNG. Leave **Scenario Seed** blank for a fresh random actor each time, or paste in a seed shown under "Seed used" to regenerate the exact same dossier later or share it with someone else.

## Disclaimer

All actors, tools, and indicators are computer-generated fiction (`TLP:AMBER+STRICT`, synthetic training data only). IOCs use RFC 5737 test ranges and reserved TLDs (`.example`, `.test`, `.invalid`) and will never resolve to live infrastructure. ATT&CKÂ® technique IDs are real, referenced for interoperability with real detection tooling.

## Usage

This is a single self-contained `apt-emulation-console.html` file â no build step, no backend, no external calls other than Google Fonts. Open it directly in a browser, or serve it as a static file.

## License

No license specified yet â all rights reserved by default. Add a `LICENSE` file if you want to permit reuse.
